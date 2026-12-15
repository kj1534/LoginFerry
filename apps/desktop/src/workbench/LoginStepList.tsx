export function LoginStepList({ checking, complete }: { checking: boolean; complete: boolean }) {
  return (
    <ol className="login-steps">
      <li>✓ 已打开终端</li>
      <li aria-current={!checking && !complete ? "step" : undefined}>
        {complete ? "✓ 已找到账号" : "在终端完成登录"}
      </li>
      <li aria-current={checking ? "step" : undefined}>
        {complete ? "✓ 已确认结果" : checking ? "正在检查结果…" : "检查结果"}
      </li>
    </ol>
  );
}
