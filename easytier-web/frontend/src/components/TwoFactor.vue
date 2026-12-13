<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { Button, Card, InputText, Message } from 'primevue'
import { Md5 } from 'ts-md5'
import type ApiClient from '../modules/api'

const props = defineProps<{ api: ApiClient }>()
const enabled = ref<boolean>()
const password = ref('')
const code = ref('')
const setup = ref<{ ticket: string; image: string; secret: string }>()
const recovery = ref<string[]>()
const busy = ref(false)
const error = ref('')
const writable = props.api.mqttOriginAllowed()

onMounted(async () => {
    if (!writable) return
    try {
        enabled.value = (await props.api.securityRequest('/auth/2fa')).enabled
    } catch { error.value = '无法读取设置，请重新登录并确认 Web 已升级。' }
})
async function submit() {
    if (busy.value || enabled.value === undefined) return
    busy.value = true
    error.value = ''
    const action = enabled.value ? 'disable' : setup.value ? 'enable' : 'begin'
    try {
        const result = await props.api.securityRequest('/auth/2fa', 'POST', {
            action, password: Md5.hashStr(password.value), code: code.value, ticket: setup.value?.ticket,
        })
        if (action === 'begin') {
            setup.value = result
        } else {
            setup.value = undefined
            password.value = ''
            recovery.value = result.recovery
        }
    } catch (e) {
        error.value = e instanceof Error && e.message === '429'
            ? '尝试过多，请在 5 分钟后重试。'
            : '请检查当前密码和验证码。如二维码已过期，请刷新并重新绑定。'
    } finally {
        code.value = ''
        busy.value = false
    }
}
</script>

<template>
    <Card class="max-w-xl">
        <template #title>双因素认证 (2FA)</template>
        <template #content>
            <Message v-if="!writable" severity="warn">请使用同源 HTTPS 或 SSH 转发到本机打开面板。登录页 API 地址也需与页面地址一致。</Message>
            <Message v-if="error" severity="error">{{ error }}</Message>
            <div v-if="recovery" class="space-y-4">
                <template v-if="recovery.length">
                    <Message severity="success">已开启。请离线保存这 8 个恢复码，仅显示一次，每个只能使用一次。</Message>
                    <div class="grid gap-2 sm:grid-cols-2"><code v-for="item in recovery" :key="item">{{ item }}</code></div>
                    <p>本次验证码已使用，登录时请等待下一组动态码。</p>
                </template>
                <Message v-else severity="success">双因素认证已关闭，恢复码已失效。</Message>
                <p>所有旧会话已失效。请重新登录。</p>
                <Button label="返回登录" @click="$router.replace({ name: 'login' })" />
            </div>
            <form v-else-if="enabled !== undefined" class="space-y-4" @submit.prevent="submit">
                <p>当前{{ enabled ? '已开启' : '未开启' }}。开启后登录 Web 需要本地密码和动态码，第三方单点登录将停用。设备重连不受影响。</p>
                <label class="block">当前密码
                    <InputText type="password" v-model="password" required autocomplete="current-password" class="block w-full" />
                </label>
                <template v-if="setup">
                    <p>请用验证器扫码或输入下方密钥，在 10 分钟内完成绑定。</p>
                    <img :src="setup.image" alt="验证器绑定二维码" class="max-w-full" />
                    <code class="break-all">{{ setup.secret }}</code>
                </template>
                <label v-if="enabled || setup" class="block">{{ enabled ? '动态验证码或恢复码' : '6 位动态验证码' }}
                    <InputText v-model.trim="code" required autocomplete="one-time-code" class="block w-full" />
                </label>
                <Button type="submit" :loading="busy" :label="enabled ? '关闭双因素认证' : setup ? '确认绑定' : '生成绑定二维码'" />
            </form>
        </template>
    </Card>
</template>
