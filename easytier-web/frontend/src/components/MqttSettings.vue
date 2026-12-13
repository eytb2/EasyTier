<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { Button, Card, InputText, Message } from 'primevue'
import type ApiClient from '../modules/api'
import type { MqttDevice } from '../modules/api'

const props = defineProps<{ api: ApiClient }>()
const writable = props.api.mqttOriginAllowed()
const rows = ref<MqttDevice[]>([])
const selected = ref<string[]>([])
const defaults = ref<MqttDevice['description']>(null)
const editing = ref(false)
const busy = ref(false)
const error = ref('')
const notice = ref('')
const bemfa = ref(true)
const form = reactive({
    host: 'mqtt.bemfa.com', port: 9503, topic: 'etmaplab', node: '', conf: '',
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
function copySettings(cfg: MqttDevice['description']) {
    editing.value = true
    if (!cfg) return
    bemfa.value = cfg.bemfa
    Object.assign(form, { host: cfg.host, port: cfg.port, topic: cfg.topic, node: cfg.node, conf: cfg.conf,
        username: '', password: '', uid: '', key: '', client_id: 'et' })
}
async function importConfig(event: Event) {
    const input = event.target as HTMLInputElement
    const file = input.files?.[0]
    input.value = ''
    if (!file) return
    try {
        if (file.size > 16384) throw new Error()
        const data = JSON.parse(await file.text())
        const uid = data.bemfa_uid || data.uid || ''
        const values = [data.host, data.node, data.conf, data.key, uid || data.client_id]
        if (values.some(value => typeof value !== 'string' || !value)) throw new Error()
        if (!uid && (!data.port || !data.topic)) throw new Error()
        bemfa.value = Boolean(uid)
        Object.assign(form, { host: data.host, node: data.node, conf: data.conf,
            key: data.key, uid, client_id: uid ? 'et' : data.client_id, topic: data.topic || 'etmaplab',
            port: data.port || 9503, username: data.username || '', password: data.password || '' })
        notice.value = '已在本机填入参数。请核对主机、端口和主题后保存。'
        error.value = ''
    } catch {
        error.value = '文件格式错误，请选择 MQTT 的 client.json 或巴法云观察程序的 config.json。'
    }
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
    if ((action !== 'save' && !targets.value.length) || !writable || busy.value) return
    if (action === 'trust' && !window.confirm('已核对所选设备的公钥？信任后将下发全局配置，只有持有对应私钥的 Core 才能继续使用该机器 ID。')) return
    if (action === 'save' && defaults.value && !window.confirm('更新全局配置并同步到已信任设备？停用状态将保留。')) return
    if (action === 'remove' && !window.confirm('撤销勾选设备的授权并删除 Web 中的配置？')) return
    error.value = notice.value = ''
    busy.value = true
    const { host, port, topic, node, conf, key, uid, client_id, username, password } = form
    const config = { host, port, topic, node, conf, key,
        ...(bemfa ? { client_id: uid, bemfa_uid: uid } : { client_id, ...(username ? { username, password } : {}) }) }
    try {
        if (action === 'save') {
            await props.api.securityRequest('/mqtt/default', 'PUT', config)
            defaults.value = await props.api.securityRequest('/mqtt/default')
            editing.value = false
        } else {
            await props.api.mqttUpdate(targets.value.map(r => r.target), action)
            selected.value = []
        }
        form.uid = form.password = form.username = form.key = ''
        notice.value = action === 'save'
            ? '已保存。新设备请核对公钥后点击「信任设备」。'
            : '已保存。在线设备将在下次心跳应用变更，通常不超过 60 秒，状态确认再等一次心跳。'
        await refresh()
    } catch (e) {
        error.value = e instanceof Error && e.message === '422'
            ? '配置无效，请检查主机、UID、密钥、主题和两个不同的 TXT 域名。'
            : '保存失败，请检查同源 HTTPS、登录状态和设备公钥后再试。'
    } finally {
        busy.value = false
    }
}
onMounted(async () => {
    if (writable) {
        try {
            defaults.value = await props.api.securityRequest('/mqtt/default')
            editing.value = !defaults.value
        } catch { error.value = '全局设置读取失败，请检查 Web 版本并重新登录。' }
    }
    refresh()
    timer = window.setInterval(() => { if (!busy.value && !document.hidden) refresh() }, 15000)
})
onUnmounted(() => window.clearInterval(timer))
</script>

<template>
    <div class="space-y-4">
        <h1 class="text-xl font-semibold">MQTT 打洞地址同步</h1>
        <p>全局配置只需保存一次。新设备首次信任后自动订阅，是否参与组网仍由设备管理中的网络开关控制。</p>
        <div v-if="defaults" class="flex flex-wrap gap-3 items-center">
            <strong>全局配置</strong>
            <span class="break-all">{{ defaults.host }}:{{ defaults.port }} · {{ defaults.topic }}</span>
            <Button size="small" outlined label="修改全局配置" @click="copySettings(defaults)" />
        </div>
        <Message v-if="!writable" severity="warn">当前只读。请使用同源 HTTPS 或 SSH 转发到 localhost 打开内嵌面板。</Message>
        <Message v-if="error" severity="error">{{ error }}</Message>
        <Message v-if="notice" severity="info">{{ notice }}</Message>
        <Card>
            <template #title>设备授权</template>
            <template #content>
                <p class="mb-3">请核对 Core 日志中的公钥。旧版单独下发的配置继续生效，点击信任后改为跟随全局配置。本地文件仍优先。</p>
                <div class="flex flex-wrap gap-3 items-center">
                    <label><input v-model="all" type="checkbox"> 全选当前设备（{{ targets.length }}/{{ rows.length }}）</label>
                    <Button size="small" label="信任设备" :disabled="!defaults || busy || !targets.length || targets.some(r => !r.verified || r.trusted)" @click="submit('trust')" />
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
                        <span class="text-sm">{{ row.trusted ? '已信任' : row.verified ? '待信任' : row.hostname ? '请升级 Core' : '未验证' }} · {{ status(row) }}</span>
                        <code class="block text-xs break-all">{{ row.target.machine }}</code>
                        <code class="block break-all text-xs mt-1">{{ row.target.public_key }}</code>
                        <span v-if="row.description" class="block text-sm break-all">{{ row.description.host }}:{{ row.description.port }} · {{ row.description.topic }}</span>
                    </label>
                    <Button v-if="row.description && writable" size="small" text label="填入公开参数" @click="copySettings(row.description)" />
                </div>
            </template>
        </Card>
        <Card v-if="writable && editing">
            <template #title>账号全局 MQTT 配置</template>
            <template #content>
                <form autocomplete="off" @submit.prevent="submit('save')">
                    <label class="block mb-4">导入本地配置（可选）
                        <input type="file" accept=".json,application/json" @change="importConfig">
                    </label>
                    <label><input v-model="bemfa" type="checkbox" @change="form.port = bemfa ? 9503 : 8883; form.host = bemfa ? 'mqtt.bemfa.com' : ''"> 巴法云（关闭后使用通用 MQTT）</label>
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
                    <p class="mb-3 text-sm">全局配置仅同步给已信任设备。密钥不回显，修改配置时请重新填写。TLS 和 DNS 回退始终启用。</p>
                    <Button type="submit" :disabled="busy" label="保存全局配置" />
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
