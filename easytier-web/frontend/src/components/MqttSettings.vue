<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { Button, Card, InputText, Message } from 'primevue'
import type ApiClient from '../modules/api'
import type { MqttDevice } from '../modules/api'

const props = defineProps<{ api: ApiClient }>()
const writable = props.api.mqttOriginAllowed()
const rows = ref<MqttDevice[]>([])
const selected = ref<string[]>([])
const busy = ref(false)
const error = ref('')
const notice = ref('')
const bemfa = ref(true)
const form = reactive({
    host: 'bemfa.com', port: 9503, topic: 'etmaplab', node: '', conf: '',
    client_id: 'et', username: '', password: '', key: '', uid: ''
})
const id = (row: MqttDevice) => row.target.machine + '/' + row.target.public_key
const targets = computed(() => rows.value.filter(row => selected.value.includes(id(row))))
const configured = computed(() => targets.value.length > 0 && targets.value.every(r => r.description))
const all = computed({
    get: () => rows.value.length > 0 && rows.value.length === targets.value.length,
    set: (check: boolean) => { selected.value = check ? rows.value.map(id) : [] },
})
function status(row: MqttDevice) {
    if (row.hostname === null) return '离线'
    if (!row.enabled) return row.subscribed || row.applied ? '等待停用' : row.description ? '已停用' : '未授权'
    if (!row.applied) return '等待设备确认'
    if (!row.subscribed) return row.fresh_map ? '重连中 · 缓存有效' : '等待订阅'
    return row.fresh_map ? '已订阅 · 地址有效' : '已订阅 · 等待有效地址'
}
function copySettings(row: MqttDevice) {
    const cfg = row.description
    if (!cfg) return
    bemfa.value = cfg.bemfa
    Object.assign(form, { host: cfg.host, port: cfg.port, topic: cfg.topic, node: cfg.node, conf: cfg.conf,
        username: '', password: '', uid: '', key: '', client_id: 'et' })
}
let timer: number | undefined
let generation = 0
async function refresh(check = false) {
    const request = ++generation
    try {
        const devices = await props.api.mqttDevices()
        if (request !== generation) return
        rows.value = devices
        selected.value = selected.value.filter(key => devices.some(r => id(r) === key))
        if (check) {
            error.value = ''
            const scope = targets.value.length ? targets.value : devices
            const active = scope.filter(r => r.applied && r.enabled && r.subscribed)
            notice.value = '最近一次设备心跳中，' + active.length + '/' + scope.length +
                ' 台已订阅，' + active.filter(r => r.fresh_map).length + ' 台有有效地址。'
        }
    } catch {
        error.value = '读取失败，请确认已登录且 Web 服务已升级。'
    }
}
async function submit(action: string) {
    if (!targets.value.length || !writable || busy.value) return
    if (action === 'remove' && !window.confirm('撤销勾选设备的授权并删除 Web 中的配置？')) return
    error.value = notice.value = ''
    busy.value = true
    const { host, port, topic, node, conf, key, uid, client_id, username, password } = form
    const config = { host, port, topic, node, conf, key,
        ...(bemfa ? { client_id: uid, bemfa_uid: uid } : { client_id, ...(username ? { username, password } : {}) }) }
    try {
        await props.api.mqttUpdate(targets.value.map(r => r.target), action, action === 'install' ? config : undefined)
        form.uid = form.password = form.username = form.key = ''
        notice.value = '已保存。在线设备将在下次心跳应用变更，通常不超过 60 秒，状态确认再等一次心跳。'
        await refresh()
    } catch (e) {
        error.value = e instanceof Error && e.message === '422'
            ? '配置无效，请检查主机、UID、密钥、主题和两个不同的 TXT 域名。'
            : '保存失败，请检查同源 HTTPS、登录状态和设备公钥后再试。'
    } finally {
        busy.value = false
    }
}
onMounted(() => {
    refresh()
    timer = window.setInterval(() => { if (!busy.value && !document.hidden) refresh() }, 15000)
})
onUnmounted(() => window.clearInterval(timer))
</script>

<template>
    <div class="space-y-4">
        <h1 class="text-xl font-semibold">MQTT 打洞地址同步</h1>
        <p>按设备下发，所有网络共享。只连接 TLS，地址过期或连接失败时保留 DNS 回退。</p>
        <Message v-if="!writable" severity="warn">当前只读。请使用同源 HTTPS 或 SSH 转发到 localhost 打开内嵌面板。</Message>
        <Message v-if="error" severity="error">{{ error }}</Message>
        <Message v-if="notice" severity="info">{{ notice }}</Message>
        <Card>
            <template #title>设备授权</template>
            <template #content>
                <p class="mb-3">请与 Core 日志中的公钥核对后勾选。新设备不会自动获权，本地文件优先的设备不参与下发。</p>
                <div class="flex flex-wrap gap-3 items-center">
                    <label><input v-model="all" type="checkbox"> 全选当前设备（{{ targets.length }}/{{ rows.length }}）</label>
                    <Button size="small" outlined label="检查连接" @click="refresh(true)" />
                    <Button v-for="[action, label] in [['enable','启用'], ['disable','停用'], ['remove','撤销授权']]"
                        :key="action" size="small" outlined :label="label" :severity="action === 'remove' ? 'danger' : 'secondary'"
                        :disabled="!writable || busy || !configured" @click="submit(action)" />
                </div>
                <p v-if="!rows.length" class="my-4">等待支持 MQTT 的 Core 通过加密 Web 连接上报公钥。</p>
                <div v-for="row in rows" :key="id(row)" class="border-t py-3 mt-3 flex gap-3 items-start flex-wrap">
                    <label class="grow min-w-0">
                        <input v-model="selected" type="checkbox" :value="id(row)">
                        <strong> {{ row.hostname || row.target.machine }} </strong>
                        <span class="text-sm">{{ status(row) }}</span>
                        <code class="block break-all text-xs mt-1">{{ row.target.public_key }}</code>
                        <span v-if="row.description" class="block text-sm break-all">{{ row.description.host }}:{{ row.description.port }} · {{ row.description.topic }}</span>
                    </label>
                    <Button v-if="row.description" size="small" text label="填入公开参数" @click="copySettings(row)" />
                </div>
            </template>
        </Card>
        <Card v-if="writable">
            <template #title>为勾选设备设置参数</template>
            <template #content>
                <form autocomplete="off" @submit.prevent="submit('install')">
                    <label><input v-model="bemfa" type="checkbox" @change="form.port = bemfa ? 9503 : 8883; form.host = bemfa ? 'bemfa.com' : ''"> 巴法云（关闭后使用通用 MQTT）</label>
                    <div class="fields">
                        <label>Broker 主机<InputText v-model.trim="form.host" required /></label>
                        <label>TLS 端口<input v-model.number="form.port" class="port" type="number" min="1" max="65535" required></label>
                        <label>主题<InputText v-model.trim="form.topic" required /></label>
                        <label v-if="bemfa">巴法云 UID（用作 Client ID）<InputText v-model.trim="form.uid" type="password" autocomplete="new-password" required /></label>
                        <template v-else>
                            <label>Client ID 前缀（自动追加设备标识）<InputText v-model.trim="form.client_id" required /></label>
                            <label>用户名（可选）<InputText v-model="form.username" /></label>
                            <label>密码<InputText v-model="form.password" type="password" autocomplete="new-password" :disabled="!form.username" /></label>
                        </template>
                        <label>Node TXT 域名<InputText v-model.trim="form.node" placeholder="node.example.org" required /></label>
                        <label>Conf TXT 域名<InputText v-model.trim="form.conf" placeholder="conf.example.org" required /></label>
                        <label>AES-256 密钥<InputText v-model.trim="form.key" type="password" autocomplete="new-password" pattern="[0-9a-fA-F]{64}" placeholder="64 位十六进制" required /></label>
                    </div>
                    <p class="mb-3 text-sm">保存会覆盖所选设备的整份配置并启用。凭据不回显，仅启停时无需重填。</p>
                    <Button type="submit" :disabled="busy || !targets.length" label="保存并下发" />
                </form>
            </template>
        </Card>
    </div>
</template>

<style scoped>
.fields { display: grid; gap: 1rem; margin: 1rem 0; grid-template-columns: repeat(auto-fit, minmax(min(100%, 17rem), 1fr)); }
.fields label { display: flex; flex-direction: column; gap: .4rem; }
.port { border: 1px solid var(--p-inputtext-border-color); border-radius: .4rem; padding: .5rem .75rem; background: var(--p-inputtext-background); }
</style>
