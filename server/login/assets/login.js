const sendForm = document.querySelector("#send-code");
const verifyForm = document.querySelector("#verify-code");
const itcode = document.querySelector("#itcode");
const code = document.querySelector("#code");
const message = document.querySelector("#message");
let submitting = false;

function showMessage(text) {
  message.hidden = !text;
  message.textContent = text;
}

function showStep(mode) {
  const verifying = mode === "verify";
  sendForm.hidden = verifying;
  verifyForm.hidden = !verifying;
  code.value = "";
  (verifying ? code : itcode).focus();
}

async function submit(event) {
  event.preventDefault();
  if (submitting) return;

  submitting = true;
  showMessage("");
  const form = event.currentTarget;
  const button = form.querySelector("button");
  const label = button.textContent;
  button.disabled = true;
  button.textContent = form === sendForm ? "发送中…" : "验证中…";

  try {
    const response = await fetch(form.action, {
      method: "POST",
      headers: { Accept: "application/json" },
      body: new URLSearchParams(new FormData(form)),
    });
    if (!response.headers.get("Content-Type")?.startsWith("application/json")) {
      throw new Error(response.status === 403
        ? "登录状态已更新，请刷新页面后重试。"
        : "请求失败，请稍后重试。");
    }
    const result = await response.json();
    if (response.ok && result.next) {
      location.replace(result.next);
      return;
    }
    showStep(result.mode);
    showMessage(result.message);
  } catch (failure) {
    showMessage(failure instanceof TypeError ? "无法连接登录服务，请稍后重试。" : failure.message);
  } finally {
    submitting = false;
    button.disabled = false;
    button.textContent = label;
  }
}

for (const form of [sendForm, verifyForm]) {
  form.addEventListener("submit", submit);
}

document.querySelector("#change-itcode").addEventListener("click", (event) => {
  event.preventDefault();
  if (!submitting) {
    showMessage("");
    showStep("send");
  }
});
