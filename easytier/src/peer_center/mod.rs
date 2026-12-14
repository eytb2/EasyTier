// peer_center is used to collect peer info into one peer node.
// the center node is selected with the following rules:
// 1. has smallest peer id
// 2. TODO: has allow_to_be_center peer feature
// peer center is not guaranteed to be stable and can be changed when peer enter or leave.
// it's used to reduce the cost to exchange infos between peers.

use std::collections::BTreeMap;

use crate::proto::api::instance::PeerInfo;
use crate::proto::peer_rpc::{DirectConnectedPeerInfo, PeerInfoForGlobalMap};

pub mod instance;
mod server;

#[derive(thiserror::Error, Debug, serde::Deserialize, serde::Serialize)]
pub enum Error {
    #[error("Digest not match, need provide full peer info to center server.")]
    DigestMismatch,
    #[error("Not center server")]
    NotCenterServer,
    #[error("Instance shutdown")]
    Shutdown,
}

pub type Digest = u64;

impl From<Vec<PeerInfo>> for PeerInfoForGlobalMap {
    fn from(peers: Vec<PeerInfo>) -> Self {
        let mut peer_map = BTreeMap::new();
        for peer in peers {
            let Some(min_lat) = min_measured_latency_us(
                peer.conns
                    .iter()
                    .filter_map(|conn| conn.stats.as_ref().map(|stats| stats.latency_us)),
            ) else {
                continue;
            };

            let dp_info = DirectConnectedPeerInfo {
                latency_ms: std::cmp::max(1, (min_lat as u32 / 1000) as i32),
            };

            // sort conn info so hash result is stable
            peer_map.insert(peer.peer_id, dp_info);
        }
        PeerInfoForGlobalMap {
            direct_peers: peer_map,
        }
    }
}

/// Lowest latency among the connections that already have a latency sample.
///
/// A freshly established connection reports `latency_us == 0` until its first
/// ping completes. Treating that as a real value would advertise the peer as
/// 1 ms away to the peer center, so latency-first routing could detour through
/// a slow or lossy link until the next report. Unmeasured connections are
/// skipped instead; a peer with none measured is left out of the report and is
/// reported once its first sample arrives, because the peer list changes then.
pub(crate) fn min_measured_latency_us(latencies_us: impl IntoIterator<Item = u64>) -> Option<u64> {
    latencies_us.into_iter().filter(|lat| *lat > 0).min()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::api::instance::{PeerConnInfo, PeerConnStats};

    fn peer_with_latencies(peer_id: u32, latencies_us: &[u64]) -> PeerInfo {
        PeerInfo {
            peer_id,
            conns: latencies_us
                .iter()
                .map(|&latency_us| PeerConnInfo {
                    stats: Some(PeerConnStats {
                        latency_us,
                        ..Default::default()
                    }),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn unmeasured_connections_are_not_reported_as_fastest() {
        assert_eq!(min_measured_latency_us([0, 306_000]), Some(306_000));
        assert_eq!(min_measured_latency_us([306_000, 0, 93_000]), Some(93_000));

        let global_map = PeerInfoForGlobalMap::from(vec![peer_with_latencies(1, &[0, 306_000])]);
        assert_eq!(global_map.direct_peers.get(&1).unwrap().latency_ms, 306);
    }

    #[test]
    fn peer_without_measured_connection_is_skipped() {
        assert_eq!(min_measured_latency_us([0, 0]), None);
        assert_eq!(min_measured_latency_us([]), None);

        let global_map = PeerInfoForGlobalMap::from(vec![
            peer_with_latencies(1, &[0, 0]),
            peer_with_latencies(2, &[93_000]),
        ]);
        assert!(!global_map.direct_peers.contains_key(&1));
        assert_eq!(global_map.direct_peers.get(&2).unwrap().latency_ms, 93);
    }

    #[test]
    fn sub_millisecond_lan_latency_is_still_reported() {
        assert_eq!(min_measured_latency_us([400]), Some(400));

        let global_map = PeerInfoForGlobalMap::from(vec![peer_with_latencies(1, &[400])]);
        assert_eq!(global_map.direct_peers.get(&1).unwrap().latency_ms, 1);
    }
}
