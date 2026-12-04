#!/usr/bin/env bash
# Conduit 记忆层共用兼容层。只被 source，不直接执行。
#
# 解决四件事：
#   1. WSL 的 bash 抢走解释器 —— 它把 D:\ 挂成 /mnt/d，git 是 Linux 版，路径判断全错且不报错
#   2. 盘符路径三种写法统一
#   3. project.yaml 只解单行标量（bash 不引 YAML 解析器）
#   4. vcs: none 的项目没有提交可比，用文件快照代替 diff
#
# 用法：. "$(dirname "$0")/_memenv.sh"

mem_guard_interp() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) return 0 ;;
    Linux*)
      if [ -n "${WSL_DISTRO_NAME:-}" ] || [ -d /mnt/d ] || [ -e /proc/sys/fs/binfmt_misc/WSLInterop ]; then
        printf '错误：当前是 WSL 的 bash，路径与 git 语义都不同。\n请改用：\n  "C:\\Program Files\\Git\\bin\\bash.exe" %s\n' "$0" >&2
        exit 2
      fi
      printf '错误：非 Windows 平台 %s，脚本只支持 Git Bash。\n' "$(uname -s)" >&2
      exit 2 ;;
    *)
      printf '错误：未知平台 %s。\n' "$(uname -s)" >&2
      exit 2 ;;
  esac
}

# D:\x / D:/x / /d/x 都归一成 /d/x
mem_path() { cygpath -u "$1" 2>/dev/null || printf '%s\n' "$1"; }

# 消掉 `..` 与末尾斜杠。cygpath 不做这件事，`/d/x/scripts/..` 会原样返回，
# 与 `D:/x` 转出来的 `/d/x` 比不上，mem_vcs 会误判成 none。
mem_realpath() { ( cd "$1" 2>/dev/null && pwd -P ) || printf '%s\n' "$1"; }

# 只有 toplevel 等于项目根本身才算 git 项目；子目录会返回父仓库的 toplevel，必须排除
mem_vcs() {
  local root top
  root=$(mem_realpath "$(mem_path "${1:-$MEM_ROOT}")")
  top=$(git -C "$root" rev-parse --show-toplevel 2>/dev/null) || { printf 'none\n'; return; }
  top=$(mem_realpath "$(mem_path "$top")")
  if [ "$top" = "$root" ]; then printf 'git\n'; else printf 'none\n'; fi
}

mem_cfg() {
  local k="$1" f="${2:-$MEM_ROOT/project.yaml}"
  [ -f "$f" ] || return 0
  grep -E "^$k:" "$f" | head -1 |
    sed -E "s/^$k:[[:space:]]*//; s/[[:space:]]+#.*$//; s/^\"(.*)\"$/\1/; s/^'(.*)'$/\1/; s/[[:space:]]+$//"
}

mem_cfglist() {
  mem_cfg "$1" "${2:-$MEM_ROOT/project.yaml}" |
    tr ',' '\n' | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//; /^$/d'
}

# vcs: none 的替代 diff —— 相对路径 + mtime + size，基线落在 docs/.memstate.lst
mem_snapshot() {
  local root
  root=$(mem_path "${1:-$MEM_ROOT}")
  ( cd "$root" && find . -type f \
      -not -path './.git/*' -not -path './target/*' -not -path './build/*' \
      -not -path './node_modules/*' -not -path './docs/.memstate.lst' \
      -printf '%P\t%T@\t%s\n' 2>/dev/null | sort )
}

mg() { git -C "$MEM_ROOT" -c color.ui=false --no-pager "$@"; }

export LANG="${LANG:-zh_CN.UTF-8}"
export LC_ALL="${LC_ALL:-$LANG}"
export TERM="${TERM:-dumb}"
