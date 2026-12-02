function createOneLogAdmissionPanel(React, components) {
  const { Button, FilterInput, Select, Alert, Stack, InteractiveTable, Modal, ConfirmModal } = components;
  const { createElement: element, useState } = React;
  const endpoint = "/onelog-auth/api/admissions";
  const roles = [
    { value: "Viewer", label: "查看者" },
    { value: "Editor", label: "编辑者" },
    { value: "Admin", label: "组织管理员" },
  ];
  const label = (value) => roles.find((item) => item.value === value)?.label ?? value;

  return function OneLogAdmissionPanel({ access, setAccess }) {
    const [adding, setAdding] = useState(false);
    const [itcode, setItcode] = useState("");
    const [role, setRole] = useState("Viewer");
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState("");
    const [revoking, setRevoking] = useState(null);

    async function update(action, identity, organizationRole) {
      setBusy(true);
      setError("");
      try {
        const result = await fetch(endpoint, {
          method: "POST", credentials: "same-origin",
          headers: { "Content-Type": "application/json", "X-OneLog-CSRF": access.csrf },
          body: JSON.stringify({ action, itcode: identity, role: organizationRole }),
        });
        if (result.status !== 204) {
          const detail = await result.text();
          throw new Error(detail.length < 200 ? detail.trim() : "准入操作失败");
        }
        setAccess((current) => ({
          ...current,
          users: action === "remove"
            ? current.users.filter((user) => user.itcode !== identity)
            : [...current.users, { itcode: identity, role: organizationRole, admission_admin: false }]
                .sort((a, b) => a.itcode.localeCompare(b.itcode)),
        }));
        if (action === "allow") {
          setAdding(false);
        }
      } catch (failure) {
        setError(failure.message || "无法连接准入服务");
      } finally {
        setBusy(false);
        setRevoking(null);
      }
    }

    function openAdd() {
      setItcode("");
      setRole("Viewer");
      setError("");
      setAdding(true);
    }

    function closeAdd() {
      if (!busy) {
        setAdding(false);
        setError("");
      }
    }

    function add(event) {
      event.preventDefault();
      const identity = itcode.trim().toLowerCase();
      if (!busy && identity) {
        void update("allow", identity, role);
      }
    }

    const columns = [
      { id: "itcode", header: "ITCODE", accessorKey: "itcode" },
      { id: "role", header: "Grafana 组织角色", cell: ({ row }) => label(row.original.role) },
      { id: "admission", header: "准入权限", cell: ({ row }) => row.original.admission_admin ? "准入管理员" : "已准入" },
      { id: "actions", header: "操作", cell: ({ row }) => row.original.admission_admin ? null :
          element(Button, { fill: "outline", variant: "destructive", size: "sm", disabled: busy,
            onClick: () => setRevoking(row.original.itcode), "aria-label": "撤销 " + row.original.itcode }, "撤销") },
    ];

    return element(Stack, { direction: "column", gap: 2 },
      element(Stack, { justifyContent: "flex-end" },
        element(Button, { icon: "plus", onClick: openAdd, disabled: busy }, "添加准入")),
      !adding && error && element(Alert, { severity: "error", title: error }),
      element(InteractiveTable, { columns, data: access.users, getRowId: (user) => user.itcode }),
      adding && element(Modal, { isOpen: true, title: "添加准入", onDismiss: closeAdd },
        element("form", { onSubmit: add },
          element(Stack, { direction: "column", gap: 2 },
            error && element(Alert, { severity: "error", title: error }),
            element(Stack, { direction: "column", gap: 0.5 },
              element("label", { htmlFor: "onelog-admission-itcode" }, "ITCODE"),
              element(FilterInput, { id: "onelog-admission-itcode", value: itcode,
                onChange: (value) => { setItcode(value); setError(""); },
                escapeRegex: false, maxLength: 64, disabled: busy, placeholder: "输入 ITCODE", autoFocus: true })),
            element(Stack, { direction: "column", gap: 0.5 },
              element("label", { htmlFor: "onelog-admission-role" }, "初始角色"),
              element(Select, { inputId: "onelog-admission-role", options: roles, value: role, disabled: busy,
                onChange: (selected) => selected?.value && setRole(selected.value), isClearable: false })),
            element(Stack, { justifyContent: "flex-end", gap: 1 },
              element(Button, { type: "button", variant: "secondary", onClick: closeAdd, disabled: busy }, "取消"),
              element(Button, { type: "submit", disabled: busy || !itcode.trim() }, "添加准入"))))),
      revoking && element(ConfirmModal, { isOpen: true, title: "撤销准入",
        body: "确定撤销 " + revoking + " 的准入并结束其登录会话？", confirmText: "撤销",
        dismissText: "取消", onDismiss: () => setRevoking(null),
        onConfirm: () => void update("remove", revoking, "") }));
  };
}
