"""Zero-dependency ELF64 + DWARF v2-v5 `.debug_line` parser for MaQueOS LoongArch64."""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path
import struct

DW_LNS_copy = 1
DW_LNS_advance_pc = 2
DW_LNS_advance_line = 3
DW_LNS_set_file = 4
DW_LNS_set_column = 5
DW_LNS_negate_stmt = 6
DW_LNS_basic_block = 7
DW_LNS_const_add_pc = 8
DW_LNS_fixed_advance_pc = 9
DW_LNS_set_prologue_end = 10
DW_LNS_set_epilogue_begin = 11
DW_LNS_set_isa = 12

DW_LNE_end_sequence = 1
DW_LNE_set_address = 2

DW_LNCT_path = 1
DW_LNCT_directory_index = 2

DW_FORM_block2 = 0x03
DW_FORM_block4 = 0x04
DW_FORM_data2 = 0x05
DW_FORM_data4 = 0x06
DW_FORM_data8 = 0x07
DW_FORM_string = 0x08
DW_FORM_block = 0x09
DW_FORM_block1 = 0x0A
DW_FORM_data1 = 0x0B
DW_FORM_flag = 0x0C
DW_FORM_strp = 0x0E
DW_FORM_udata = 0x0F
DW_FORM_strx = 0x1A
DW_FORM_data16 = 0x1E
DW_FORM_line_strp = 0x1F
DW_FORM_strx1 = 0x25
DW_FORM_strx2 = 0x26
DW_FORM_strx3 = 0x27
DW_FORM_strx4 = 0x28


class _Reader:
    __slots__ = ('d', 'p')

    def __init__(self, data: bytes, pos: int = 0):
        self.d = data
        self.p = pos

    def u8(self) -> int:
        v = self.d[self.p]
        self.p += 1
        return v

    def s8(self) -> int:
        v = struct.unpack_from('<b', self.d, self.p)[0]
        self.p += 1
        return v

    def u16(self) -> int:
        v = struct.unpack_from('<H', self.d, self.p)[0]
        self.p += 2
        return v

    def u32(self) -> int:
        v = struct.unpack_from('<I', self.d, self.p)[0]
        self.p += 4
        return v

    def u64(self) -> int:
        v = struct.unpack_from('<Q', self.d, self.p)[0]
        self.p += 8
        return v

    def uleb(self) -> int:
        val = 0
        shift = 0
        while True:
            b = self.d[self.p]
            self.p += 1
            val |= (b & 0x7F) << shift
            if not (b & 0x80):
                return val
            shift += 7

    def sleb(self) -> int:
        val = 0
        shift = 0
        while True:
            b = self.d[self.p]
            self.p += 1
            val |= (b & 0x7F) << shift
            shift += 7
            if not (b & 0x80):
                if b & 0x40:
                    val -= 1 << shift
                return val

    def cstr(self) -> str:
        end = self.d.find(b'\x00', self.p)
        if end < 0:
            end = len(self.d)
        s = self.d[self.p:end].decode('utf-8', 'replace')
        self.p = end + 1
        return s

    def skip(self, n: int) -> None:
        self.p += n


@dataclass(frozen=True)
class SrcLoc:
    file: str
    line: int

    def __str__(self) -> str:
        return f'{self.file}:{self.line}'


def _cstr_at(buf: bytes, off: int) -> str:
    if off >= len(buf):
        return ''
    end = buf.find(b'\x00', off)
    if end < 0:
        end = len(buf)
    return buf[off:end].decode('utf-8', 'replace')


def _normalize_path(directory: str, name: str) -> str:
    if not name:
        return ''
    name = name.replace('\\', '/')
    directory = (directory or '').replace('\\', '/')
    if name.startswith('/'):
        path = name
    elif directory:
        path = f'{directory}/{name}'
    else:
        path = name
    while '/./' in path:
        path = path.replace('/./', '/')
    if path.startswith('./'):
        path = path[2:]
    for anchor in ('/kernel/', '/xtfs/', '/tools/'):
        idx = path.rfind(anchor)
        if idx >= 0:
            return path[idx + 1:]
    # MaQueOS compiles inside `<project>/kernel/` so relative paths look like `mm/memory.c` or `init/main.c`
    for sub in ('init/', 'drv/', 'excp/', 'mm/', 'proc/', 'fs/', 'include/'):
        if path.startswith(sub):
            return 'kernel/' + path
    return path


def _parse_elf64_sections(data: bytes) -> dict[str, tuple[int, int]]:
    if len(data) < 64 or data[:6] != b'\x7fELF\x02\x01':
        return {}
    shoff = struct.unpack_from('<Q', data, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 58)
    if not shoff or not shnum or shstrndx >= shnum:
        return {}
    str_hdr = shoff + shstrndx * shentsize
    str_off, str_size = struct.unpack_from('<QQ', data, str_hdr + 24)
    strtab = data[str_off:str_off + str_size]
    sections: dict[str, tuple[int, int]] = {}
    for i in range(shnum):
        hdr = shoff + i * shentsize
        name_off = struct.unpack_from('<I', data, hdr)[0]
        sec_off, sec_size = struct.unpack_from('<QQ', data, hdr + 24)
        name = _cstr_at(strtab, name_off)
        if name:
            sections[name] = (sec_off, sec_size)
    return sections


class LineTable:
    """Address -> (file, line) resolver from an ELF64 binary's `.debug_line`."""

    def __init__(self, elf_path: Path | str | None) -> None:
        self._addrs: list[int] = []
        self._locs: list[SrcLoc | None] = []
        self.ok = False
        self.files: list[str] = []
        self.reason: str | None = None
        if not elf_path:
            return
        p = Path(elf_path)
        if not p.is_file():
            self.reason = 'ELF file not found'
            return
        data = p.read_bytes()
        sections = _parse_elf64_sections(data)
        if '.debug_line' not in sections:
            self.reason = 'No .debug_line section'
            return
        line_off, line_size = sections['.debug_line']
        self._line_str = self._slice(data, sections.get('.debug_line_str'))
        self._str = self._slice(data, sections.get('.debug_str'))

        rows: list[tuple[int, SrcLoc | None]] = []
        try:
            self._parse_section(data, line_off, line_size, rows)
        except Exception as exc:
            self.reason = f'{type(exc).__name__}: {exc}'
            return
        if not rows:
            self.reason = 'Empty .debug_line table'
            return

        rows.sort(key=lambda r: (r[0], r[1] is not None))
        self.files = sorted({loc.file for _, loc in rows if loc and loc.file})
        for addr, loc in rows:
            if self._addrs and self._addrs[-1] == addr:
                self._locs[-1] = loc
            else:
                self._addrs.append(addr)
                self._locs.append(loc)
        self.ok = True

    @staticmethod
    def _slice(data: bytes, pair: tuple[int, int] | None) -> bytes:
        if not pair:
            return b''
        return data[pair[0]:pair[0] + pair[1]]

    def resolve(self, pc: int | None) -> SrcLoc | None:
        if not self.ok or pc is None:
            return None
        i = bisect_right(self._addrs, pc) - 1
        if i < 0:
            return None
        return self._locs[i]

    def _parse_section(self, data: bytes, off: int, size: int, rows: list) -> None:
        end = off + size
        r = _Reader(data, off)
        while r.p < end:
            unit_start = r.p
            length = r.u32()
            if length == 0xFFFFFFFF:
                length = r.u64()
                offsize = 8
            else:
                offsize = 4
            if length == 0:
                break
            unit_end = r.p + length
            self._parse_unit(r, unit_end, offsize, rows)
            r.p = unit_end
            if r.p <= unit_start:
                break

    def _parse_unit(self, r: _Reader, unit_end: int, offsize: int, rows: list) -> None:
        version = r.u16()
        if version >= 5:
            r.u8()
            r.u8()
        header_len = r.u64() if offsize == 8 else r.u32()
        prog_start = r.p + header_len
        min_inst = r.u8()
        if version >= 4:
            r.u8()
        r.u8()  # default_is_stmt
        line_base = r.s8()
        line_range = r.u8()
        opcode_base = r.u8()
        std_lens = [r.u8() for _ in range(opcode_base - 1)]
        if version >= 5:
            files, first_file = self._tables_v5(r, offsize)
        else:
            files, first_file = self._tables_v2(r)
        r.p = prog_start
        self._run_program(r, unit_end, rows, files, first_file, min_inst, line_base, line_range, opcode_base, std_lens)

    def _tables_v2(self, r: _Reader) -> tuple[list[str], int]:
        dirs = ['']
        while True:
            s = r.cstr()
            if not s:
                break
            dirs.append(s)
        files = ['']
        while True:
            name = r.cstr()
            if not name:
                break
            di = r.uleb()
            r.uleb()
            r.uleb()
            files.append(_normalize_path(dirs[di] if di < len(dirs) else '', name))
        return files, 1

    def _tables_v5(self, r: _Reader, offsize: int) -> tuple[list[str], int]:
        dirs = self._entries_v5(r, offsize)
        files_raw = self._entries_v5(r, offsize, want_dir=True)
        files = []
        for name, di in files_raw:
            base = dirs[di][0] if di < len(dirs) else ''
            files.append(_normalize_path(base, name))
        return files, 0

    def _entries_v5(self, r: _Reader, offsize: int, want_dir: bool = False):
        nfmt = r.u8()
        fmt = [(r.uleb(), r.uleb()) for _ in range(nfmt)]
        count = r.uleb()
        out = []
        for _ in range(count):
            path = ''
            diridx = 0
            for ctype, form in fmt:
                val = self._form(r, form, offsize)
                if ctype == DW_LNCT_path and isinstance(val, str):
                    path = val
                elif ctype == DW_LNCT_directory_index and isinstance(val, int):
                    diridx = val
            out.append((path, diridx) if want_dir else (path, 0))
        return out

    def _form(self, r: _Reader, form: int, offsize: int):
        if form == DW_FORM_string:
            return r.cstr()
        if form == DW_FORM_line_strp:
            return _cstr_at(self._line_str, r.u64() if offsize == 8 else r.u32())
        if form == DW_FORM_strp:
            return _cstr_at(self._str, r.u64() if offsize == 8 else r.u32())
        if form == DW_FORM_udata:
            return r.uleb()
        if form in (DW_FORM_data1, DW_FORM_flag):
            return r.u8()
        if form == DW_FORM_data2:
            return r.u16()
        if form == DW_FORM_data4:
            return r.u32()
        if form == DW_FORM_data8:
            return r.u64()
        if form == DW_FORM_data16:
            r.skip(16)
            return None
        if form == DW_FORM_block1:
            r.skip(r.u8())
            return None
        if form == DW_FORM_block2:
            r.skip(r.u16())
            return None
        if form == DW_FORM_block4:
            r.skip(r.u32())
            return None
        if form == DW_FORM_block:
            r.skip(r.uleb())
            return None
        if form == DW_FORM_strx:
            return r.uleb()
        if form in (DW_FORM_strx1, DW_FORM_strx2, DW_FORM_strx3, DW_FORM_strx4):
            r.skip(form - DW_FORM_strx1 + 1)
            return None
        return None

    def _run_program(
        self, r: _Reader, unit_end: int, rows: list, files: list[str], first_file: int,
        min_inst: int, line_base: int, line_range: int, opcode_base: int, std_lens: list[int],
    ) -> None:
        def fname(idx: int) -> str:
            return files[idx] if 0 <= idx < len(files) else ''

        addr = 0
        default_file = first_file if first_file else 1
        file_idx = default_file
        line = 1

        def emit(is_end: bool):
            if is_end:
                rows.append((addr, None))
            elif line > 0:
                rows.append((addr, SrcLoc(fname(file_idx), line)))

        while r.p < unit_end:
            op = r.u8()
            if op >= opcode_base:
                adj = op - opcode_base
                addr += min_inst * (adj // line_range)
                line += line_base + (adj % line_range)
                emit(False)
                continue
            if op == 0:
                length = r.uleb()
                nxt = r.p + length
                if length == 0:
                    continue
                sub = r.u8()
                if sub == DW_LNE_end_sequence:
                    emit(True)
                    addr, file_idx, line = 0, default_file, 1
                elif sub == DW_LNE_set_address:
                    n = nxt - r.p
                    addr = r.u64() if n >= 8 else (r.u32() if n >= 4 else 0)
                r.p = nxt
                continue
            if op == DW_LNS_copy:
                emit(False)
            elif op == DW_LNS_advance_pc:
                addr += min_inst * r.uleb()
            elif op == DW_LNS_advance_line:
                line += r.sleb()
            elif op == DW_LNS_set_file:
                file_idx = r.uleb()
            elif op == DW_LNS_const_add_pc:
                addr += min_inst * ((255 - opcode_base) // line_range)
            elif op == DW_LNS_fixed_advance_pc:
                addr += r.u16()
            elif op in (DW_LNS_set_column, DW_LNS_set_isa):
                r.uleb()
            elif op in (DW_LNS_negate_stmt, DW_LNS_basic_block, DW_LNS_set_prologue_end, DW_LNS_set_epilogue_begin):
                pass
            else:
                for _ in range(std_lens[op - 1] if op - 1 < len(std_lens) else 0):
                    r.uleb()


def load_source_bundle(project_dir: Path | None, rel_paths: set[str]) -> dict[str, str]:
    """Load referenced kernel source files (excluding huge font bitmaps) for inline browser inspection."""
    if not project_dir:
        return {}
    bundle: dict[str, str] = {}
    for rel in sorted(rel_paths):
        if not rel or rel.endswith('font.c'):
            continue
        candidate = (project_dir / rel).resolve()
        try:
            candidate.relative_to(project_dir.resolve())
        except ValueError:
            continue
        if candidate.is_file() and candidate.stat().st_size <= 65536:
            bundle[rel] = candidate.read_text(encoding='utf-8', errors='replace')
    return bundle
