#!/usr/bin/env python3
"""Embed the admission view in the pinned Grafana Users chunk and rehash its entrypoint."""

import argparse
import base64
import hashlib
import json
from pathlib import Path


PAGE = "UserListPage.dee3013ee36d1c66c7a4.js"
RUNTIME = "runtime.f613ddeb1c6e63007ade.js"
MANIFEST = "assets-manifest.json"
UPSTREAM = {
    PAGE: "bc9473e6dc9f5d882083a0e14ab998a6fdcb5721b93578b01bd78add4e66e627",
    RUNTIME: "e2a934e03318ccdd1c77b4b301ff6d48891a279ee3ce38cc2840149d719ac559",
    MANIFEST: "fa2426fbfa537a777e280f54516182ffd59f77b2d5e07923ea8695935fc19e43",
}


def checked_asset(directory, name):
    data = (directory / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != UPSTREAM[name]:
        raise ValueError(f"{name} differs from the supported Grafana 12.3.3 amd64 image")
    return data.decode()


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"expected a single Grafana anchor: {old}")
    return text.replace(old, new, 1)


def patched_name(original, data):
    module = original.split(".", 1)[0]
    return f"{module}.{hashlib.sha256(data).hexdigest()[:20]}.js"


def without_sourcemap(script):
    return script.split("\n//# sourceMappingURL=", 1)[0]


def patch_users_page(text, panel):
    init = (
        "const OneLogAdmissionPanel=createOneLogAdmissionPanel(h,{Button:P.$n,FilterInput:H.Z,"
        "Select:a(18857).l6,Alert:N.F,Stack:ee.B,InteractiveTable:Be.j,Modal:De.a,ConfirmModal:a(71599).u});"
    )
    text = replace_once(text, "function Is(){", panel + "\n" + init + "\nfunction Is(){")
    text = replace_once(
        text,
        ',j=r&&n;return(0,e.jsxs)(T.Y,{navId:"global-users",children:[j?',
        ''';
const [admission,setAdmission]=h.useState(null);
h.useEffect(()=>{
  const controller=new AbortController();
  fetch("/onelog-auth/api/admissions",{credentials:"same-origin",cache:"no-store",signal:controller.signal})
    .then(response=>response.ok?response.json():null)
    .then(data=>{if(data){setAdmission(data);x("onelog-admission");}})
    .catch(()=>{});
  return ()=>controller.abort();
},[]);
const j=(r&&n)||!!admission;
return(0,e.jsxs)(T.Y,{navId:"global-users",children:[j?''',
    )
    text = replace_once(
        text,
        'children:[(0,e.jsx)(d.o,{label:(0,t.t)("admin.user-list-page.label-all-users"',
        '''children:[admission&&(0,e.jsx)(d.o,{label:"准入管理",active:c==="onelog-admission",onChangeTab:()=>x("onelog-admission")}),n&&(0,e.jsx)(d.o,{label:(0,t.t)("admin.user-list-page.label-all-users"''',
    )
    text = replace_once(
        text,
        ',(0,e.jsx)(d.o,{label:(0,t.t)("admin.user-list-page.label-organization-users"',
        ',r&&(0,e.jsx)(d.o,{label:(0,t.t)("admin.user-list-page.label-organization-users"',
    )
    text = replace_once(
        text,
        'p.$.anonymousEnabled&&(0,e.jsx)(d.o',
        'r&&n&&p.$.anonymousEnabled&&(0,e.jsx)(d.o',
    )
    text = replace_once(
        text,
        'c?Ts[c]:(0,e.jsx)(be,{})',
        'admission&&c==="onelog-admission"?(0,e.jsx)(OneLogAdmissionPanel,{access:admission,setAccess:setAdmission}):c?Ts[c]:(0,e.jsx)(be,{})',
    )
    text = replace_once(
        text,
        ',o&&(0,e.jsx)(P.z9,{href:"org/users/invite",children:(0,e.jsx)(t.x6,{i18nKey:"users.users-action-bar-unconnected.invite",children:"Invite"})})',
        '',
    )
    return without_sourcemap(text)


def replace_entrypoints(manifest, old_path, new_path, integrity):
    manifest["runtime.js"]["src"] = new_path
    manifest["runtime.js"]["integrity"] = integrity
    replacements = 0
    for endpoint in manifest["entrypoints"].values():
        scripts = endpoint.get("assets", {}).get("js", [])
        for i, asset in enumerate(scripts):
            if asset == old_path:
                scripts[i] = new_path
                replacements += 1
    if replacements != 4:
        raise ValueError("Grafana runtime entrypoints changed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("grafana_build", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    panel = Path(__file__).with_name("panel.js").read_text()
    page = patch_users_page(checked_asset(args.grafana_build, PAGE), panel).encode()
    page_name = patched_name(PAGE, page)
    runtime = without_sourcemap(replace_once(
        checked_asset(args.grafana_build, RUNTIME), PAGE.split(".")[1], page_name.split(".")[1],
    )).encode()
    runtime_name = patched_name(RUNTIME, runtime)
    manifest = json.loads(checked_asset(args.grafana_build, MANIFEST))
    sri = "sha384-" + base64.b64encode(hashlib.sha384(runtime).digest()).decode()
    replace_entrypoints(manifest, f"public/build/{RUNTIME}", f"public/build/{runtime_name}", sri)

    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / page_name).write_bytes(page)
    (args.output / runtime_name).write_bytes(runtime)
    (args.output / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n")
    (args.output / "admission.env").write_text(
        f"ONELOG_ADMISSION_PAGE={page_name}\nONELOG_ADMISSION_RUNTIME={runtime_name}\n",
    )


if __name__ == "__main__":
    main()
