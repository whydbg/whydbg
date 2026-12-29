"""`why export ida|binja|ghidra|json [path]`: the runtime truth, into your disassembler.

What whydbg learned in this session goes into a script for the tool you
already use: the verdict at the crash, the allocation, free and write sites
of the cause chain, every instruction the recorded call ran (highlighted,
with its hit count and the values it produced), and the struct layouts
recovered from the heap, applied as types. Addresses are file addresses,
so the script works whatever base the tool loaded the binary at.
"""

from __future__ import annotations

import json
import os
import re
from typing import Dict, List, Optional, Tuple

import gdb  # type: ignore

from whydbg import funcview as fv
from whydbg import gdb_plugin as gp
from whydbg import recorder, structs

TOOLS = ("ida", "binja", "ghidra", "json")
KIND_WORD = {"alloc": "allocated here", "free": "freed here", "write": "wrote here",
             "crash": "crashed here", "reuse": "reallocated here", "realloc": "reallocated here"}


def _exe() -> Optional[Tuple[str, int]]:
    path = gdb.current_progspace().filename
    if not path:
        return None
    for lo, _hi, _p, mpath in sorted(gp.mappings()):
        if mpath and os.path.realpath(mpath) == os.path.realpath(path):
            return path, lo
    return path, 0


def _file_addr(pc: int, exe: str) -> Optional[int]:
    hit = fv.to_file(pc)
    if not hit or os.path.realpath(hit[0].path) != os.path.realpath(exe):
        return None
    return hit[1]


def _report() -> Optional[dict]:
    if gp.LAST_REPORT and gp.LAST_REPORT[0] == gp.STOP_ID:
        return gp.LAST_REPORT[1]
    from whydbg import integrations
    return integrations.instant_report()


def _c_for_tools(decl: str) -> str:
    """Our declarations with comments stripped and portable integer types."""
    decl = re.sub(r"//.*", "", decl)
    decl = re.sub(r"/\*.*?\*/", "", decl)
    decl = decl.replace("uint64_t", "unsigned long long").replace("size_t", "unsigned long")
    return "\n".join(l.rstrip() for l in decl.split("\n") if l.strip())


def collect() -> dict:
    exe = _exe()
    if exe is None:
        raise gdb.GdbError("why export: no program loaded")
    path, _base = exe
    e = fv.load_elf(path)
    data: dict = {"binary": os.path.basename(path), "pie": bool(e and e.pie),
                  "link_base": e.link_base if e else 0, "comments": [], "coverage": [],
                  "names": [], "decls": [], "verdict": None}
    comments: Dict[int, List[str]] = {}

    def note(pc: Optional[int], text: str) -> None:
        if pc is None:
            return
        fa = _file_addr(pc, path)
        if fa is not None:
            lst = comments.setdefault(fa, [])
            if text not in lst:
                lst.append(text)

    r = _report() if gp.is_live() else None
    if r:
        v = r.get("verdict") or {}
        data["verdict"] = {"kind": v.get("kind"), "text": v.get("text"), "signature": r.get("signature")}
        crash = (r.get("crash_site") or {}).get("pc")
        note(crash, f"whydbg: {v.get('kind', 'crash').upper()} - {v.get('text', '')}")
        for st in r.get("chain") or []:
            site = st.get("site") or {}
            word = KIND_WORD.get(st.get("kind"), st.get("kind"))
            if st.get("kind") == "write" and st.get("new") is not None:
                word += f" ({st['new']:#x} at {st.get('addr', 0):#x})"
            elif st.get("addr"):
                word += f" ({st['addr']:#x})"
            note(site.get("pc"), f"whydbg: {word}")
    rec = recorder.LAST
    if rec is not None:
        rows = fv._insns(fv.Target(rec.start, rec.end, "", None))
        fv._record_insns(rows, rec)
        for row in rows:
            if row.hits:
                fa = _file_addr(row.pc, path)
                if fa is None:
                    continue
                data["coverage"].append([fa, row.hits])
                note(row.pc, f"x{row.hits}" + (f"  {row.note}" if row.note else ""))
    if gp.is_live():
        try:
            if not structs.LAYOUTS:
                structs.infer_all()
        except Exception:
            pass
    for name, lay in structs.LAYOUTS.items():
        data["decls"].append(_c_for_tools(lay.c()))
        for s in lay.slots:
            for pc, store in s.pcs:
                note(pc, f"{'writes' if store else 'reads'} {name}.{s.name}")
    # stripped functions get IDA-style names only where they matter
    if e is not None:
        for fa in sorted(comments):
            f = e.function_at(fa)
            if f is not None and f.name is None:
                nm = f"sub_{f.start:x}"
                if [f.start, nm] not in data["names"]:
                    data["names"].append([f.start, nm])
    data["comments"] = [[a, "\n".join(t)] for a, t in sorted(comments.items())]
    return data


HEADER = '''# whydbg export for {tool}: {binary}
# Generated in GDB by `why export {key}`. {how}
# Comments: the verdict at the crash, the cause chain, and every instruction the
# recorded call ran (hit count, values). Executed code is highlighted green.
# Struct layouts recovered from the heap are added as types.
import json
DATA = json.loads(r"""{data}""")
'''

IDA = HEADER + '''
import idaapi, idc
delta = idaapi.get_imagebase() - DATA["link_base"]
if not DATA["pie"]:
    delta = 0
def ea(a):
    return a + delta
for a, text in DATA["comments"]:
    old = idc.get_cmt(ea(a), 0) or ""
    if text not in old:
        idc.set_cmt(ea(a), (old + "\\n" if old else "") + text, 0)
for a, hits in DATA["coverage"]:
    idc.set_color(ea(a), idc.CIC_ITEM, 0xC8F0C8)
for decl in DATA["decls"]:
    idc.parse_decls(decl, idc.PT_SILENT)
if DATA["verdict"]:
    print("whydbg: " + (DATA["verdict"]["text"] or ""))
print("whydbg: %d comments, %d executed instructions, %d types" % (
    len(DATA["comments"]), len(DATA["coverage"]), len(DATA["decls"])))
'''

BINJA = HEADER + '''
from binaryninja import HighlightStandardColor
view = bv  # the console's current BinaryView
delta = view.start - DATA["link_base"] if DATA["pie"] else 0
for a, text in DATA["comments"]:
    view.set_comment_at(a + delta, text)
for a, hits in DATA["coverage"]:
    for f in view.get_functions_containing(a + delta):
        f.set_user_instr_highlight(a + delta, HighlightStandardColor.GreenHighlightColor)
for decl in DATA["decls"]:
    try:
        parsed = view.parse_types_from_string(decl)
        for name, t in parsed.types.items():
            view.define_user_type(name, t)
    except Exception as e:
        print("whydbg: could not add a type: %s" % e)
if DATA["verdict"]:
    print("whydbg: " + (DATA["verdict"]["text"] or ""))
print("whydbg: %d comments, %d executed instructions, %d types" % (
    len(DATA["comments"]), len(DATA["coverage"]), len(DATA["decls"])))
'''

GHIDRA = HEADER + '''
# @category whydbg
from ghidra.program.model.listing import CodeUnit
from ghidra.program.model.data import DataTypeConflictHandler
from ghidra.app.util.cparser.C import CParser
from java.awt import Color
delta = currentProgram.getImageBase().getOffset() - DATA["link_base"] if DATA["pie"] else 0
listing = currentProgram.getListing()
for a, text in DATA["comments"]:
    addr = toAddr(a + delta)
    old = listing.getComment(CodeUnit.PRE_COMMENT, addr)
    if not old or text not in old:
        listing.setComment(addr, CodeUnit.PRE_COMMENT, (old + "\\n" if old else "") + text)
_headed = getState().getTool() is not None  # a tool exists only in the GUI;
for a, hits in DATA["coverage"]:            # setBackgroundColor throws without one
    if not _headed:
        break
    try:
        setBackgroundColor(toAddr(a + delta), Color(200, 240, 200))
    except:  # noqa: E722 -- a stray Java exception must not abort the rest of the script
        pass
dtm = currentProgram.getDataTypeManager()
for decl in DATA["decls"]:
    try:
        dt = CParser(dtm).parse(decl)
        dtm.addDataType(dt, DataTypeConflictHandler.REPLACE_HANDLER)
    except Exception as e:
        print("whydbg: could not add a type: %s" % e)
if DATA["verdict"]:
    print("whydbg: " + (DATA["verdict"]["text"] or ""))
print("whydbg: %d comments, %d executed instructions, %d types" % (
    len(DATA["comments"]), len(DATA["coverage"]), len(DATA["decls"])))
'''

HOW = {"ida": "Run it with File > Script file.",
       "binja": "Run it from the Python console: exec(open(\"<path>\").read()).",
       "ghidra": "Put it in a script directory and run it from the Script Manager (Jython or PyGhidra)."}
TEMPLATES = {"ida": IDA, "binja": BINJA, "ghidra": GHIDRA}
NAMES = {"ida": "IDA Pro", "binja": "Binary Ninja", "ghidra": "Ghidra"}


def render(tool: str, data: dict) -> str:
    if tool == "json":
        return json.dumps(data, indent=1)
    text = json.dumps(data, indent=1).replace('"""', '\\"\\"\\"')
    return TEMPLATES[tool].format(tool=NAMES[tool], binary=data["binary"], key=tool,
                                  how=HOW[tool], data=text)


def run(arg: str) -> None:
    words = arg.split()
    if not words or words[0] not in TOOLS:
        raise gdb.GdbError(f"usage: why export {{{'|'.join(TOOLS)}}} [path]")
    tool = words[0]
    data = collect()
    ext = "json" if tool == "json" else "py"
    safe = re.sub(r"[^\w.-]", "_", data["binary"])
    path = words[1] if len(words) > 1 else f"whydbg_{tool}_{safe}.{ext}"
    with open(path, "w") as fh:
        fh.write(render(tool, data))
    print(f"whydbg: wrote {path}: {len(data['comments'])} comments, {len(data['coverage'])} executed "
          f"instructions, {len(data['decls'])} struct types"
          + (f" ({HOW[tool]})" if tool in HOW else ""))
    if not data["coverage"]:
        print(f"{gp.DIM}   `why func --trace` first adds the executed instructions and their values{gp.RESET}")
