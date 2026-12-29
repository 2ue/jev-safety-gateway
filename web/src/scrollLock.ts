import { onBeforeUnmount, watch } from 'vue'

let lockCount = 0
let previousOverflow = ''
let previousPaddingRight = ''

/**
 * 引用计数式锁定 body 滚动。弹窗、抽屉与确认框可能同时打开，
 * 只有最后一个持有者释放时才恢复页面滚动，避免先关的弹窗把后开弹窗的锁清掉。
 */
export function lockBodyScroll(): () => void {
  if (typeof document === 'undefined') return () => {}
  if (lockCount === 0) {
    previousOverflow = document.body.style.overflow
    previousPaddingRight = document.body.style.paddingRight
    const scrollbar = window.innerWidth - document.documentElement.clientWidth
    if (scrollbar > 0) document.body.style.paddingRight = `${scrollbar}px`
    document.body.style.overflow = 'hidden'
  }
  lockCount++
  let released = false
  return () => {
    if (released) return
    released = true
    lockCount = Math.max(0, lockCount - 1)
    if (lockCount === 0) {
      document.body.style.overflow = previousOverflow
      document.body.style.paddingRight = previousPaddingRight
    }
  }
}

/** 在 active 为 true 期间锁定 body 滚动，组件卸载时自动释放。 */
export function useBodyScrollLock(active: () => boolean): void {
  let release: (() => void) | null = null
  const sync = (on: boolean): void => {
    if (on && !release) {
      release = lockBodyScroll()
    } else if (!on && release) {
      release()
      release = null
    }
  }
  const stop = watch(active, sync, { immediate: true })
  onBeforeUnmount(() => {
    stop()
    release?.()
    release = null
  })
}
