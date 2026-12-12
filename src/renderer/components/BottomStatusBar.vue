<script setup lang="ts">
import { Fingerprint, LockKeyhole, RotateCcw } from '@lucide/vue';

defineProps<{ busy: boolean }>();
</script>

<template>
  <footer class="bottom-bar">
    <div class="engine-state">
      <span class="status-dot" :class="{ busy }" />
      <b>{{ busy ? '本地引擎执行中' : '本地引擎就绪' }}</b>
    </div>
    <div class="runtime-stats">
      <span><LockKeyhole :size="14" />只读沙箱探测 · 原始密钥零落盘</span>
      <span><RotateCcw :size="14" />修改前自动备份 · 支持一键回滚</span>
      <span><Fingerprint :size="14" />SHA-256 指纹校验（篡改自动失效）</span>
    </div>
  </footer>
</template>
