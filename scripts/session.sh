#!/usr/bin/env bash
# 会话事务：给新会话一份可直接用的 context pack；收尾时出 handoff 草稿。
#
# 用法：
#   scripts/session.sh start <project> [task]      只读，不改任何文件
#   scripts/session.sh end   <project> [--write]   草稿打到 stdout；--write 追加进 handoff 前要确认
#
# 退出码：0 正常 / 1 用法错 / 2 环境不对（非 Git Bash）/ 3 缺关键文件 / 4 用户取消

set -u

SELF_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SELF_DIR/_memenv.sh"
mem_guard_interp || exit 2

MEM_ROOT=$(cd "$SELF_DIR/.." && pwd -P)

usage() {
  cat <<'EOF'
用法:
  scripts/session.sh start <project> [task]      输出 context pack（只读）
  scripts/session.sh end   <project> [--write]   输出 handoff 草稿
任务名默认取 docs/handoff/CURRENT 第一行。
EOF
  exit "${1:-1}"
}

MODE=${1:-}
PROJ=${2:-}
shift 2 2>/dev/null || true
ARG_TASK=""
WRITE=0
for a in "$@"; do
  case "$a" in
    --write) WRITE=1 ;;
    *) ARG_TASK=$a ;;
  esac
done

[ -z "$MODE" ] && usage 1
[ -z "$PROJ" ] && usage 1

GAPS=""
gap() { GAPS="${GAPS}- $1"$'\n'; }
sep() { printf '\n===== %s =====\n' "$1"; }
show_path() { cygpath -w "$1" 2>/dev/null || printf '%s\n' "$1"; }

# ---------- start ----------

do_start() {
  local id branch task hand auth

  # 先定位任务：第 0 段的授权边界和第 3 段都要用
  if [ -n "$ARG_TASK" ]; then
    task=$ARG_TASK
  elif [ -f "$MEM_ROOT/docs/handoff/CURRENT" ]; then
    task=$(head -1 "$MEM_ROOT/docs/handoff/CURRENT" | tr -d '\r')
  else
    task=""
  fi
  hand="$MEM_ROOT/docs/handoff/$task.md"

  printf '\n########## %s context pack ##########\n' "$PROJ"
  printf '生成时间：%s\n' "$(date '+%Y-%m-%d %H:%M')"

  sep '0. 开工约束'
  printf '先复述三件事，等对方确认后再动手：\n'
  printf '  1) 这个项目在做什么\n  2) 当前任务是什么\n  3) 下一步那一件事\n'
  printf '不要跳过确认直接改文件。\n'
  auth=""
  if [ -n "$task" ] && [ -f "$hand" ]; then
    auth=$(awk '/^## 授权边界/{f=1;next} /^## /{f=0} f' "$hand" | sed '/^$/d')
  fi
  if [ -n "$auth" ]; then
    printf '本任务授权边界：\n%s\n' "$auth"
  else
    printf '本任务未声明授权边界，默认只读：改任何文件前先说明并等确认。\n'
  fi

  sep '1. 项目身份'
  id=$(mem_cfg id)
  if [ -z "$id" ]; then gap "project.yaml 缺 id"; else
    printf 'id       : %s\n' "$id"
    [ "$id" != "$PROJ" ] && printf '注意     : 命令行给的是 %s，与 project.yaml 不一致\n' "$PROJ"
  fi
  printf 'path     : %s\n' "$(mem_cfg path)"
  printf 'stack    : %s\n' "$(mem_cfg stack)"
  printf 'vcs      : %s\n' "$(mem_vcs "$MEM_ROOT")"
  if [ "$(mem_vcs "$MEM_ROOT")" = "git" ]; then
    branch=$(mg rev-parse --abbrev-ref HEAD 2>/dev/null) || branch='(读取失败)'
    printf 'branch   : %s\n' "$branch"
    printf '最近 5 条提交:\n'
    mg log --oneline -5 2>/dev/null | sed 's/^/  /' || printf '  (git log 失败)\n'
  else
    printf '非 git 项目，无提交历史（见 project.yaml 的 vcs: none）\n'
  fi

  sep '2. 规则摘要（AGENTS.md 硬约定）'
  if [ -f "$MEM_ROOT/AGENTS.md" ]; then
    awk '/^## 硬约定/{f=1;next} /^## /{f=0} f' "$MEM_ROOT/AGENTS.md" | sed '/^$/d'
  else
    gap "AGENTS.md 不存在"
    printf '缺少 AGENTS.md，需人工确认\n'
  fi

  sep '3. 当前任务'
  if [ -z "$task" ]; then
    gap "docs/handoff/CURRENT 不存在"
    printf '缺少 docs/handoff/CURRENT，需人工确认\n'
  fi

  if [ -n "$task" ]; then
    printf '任务名   : %s\n' "$task"
    hand="$MEM_ROOT/docs/handoff/$task.md"
    if [ -f "$hand" ]; then
      printf '状态行   : %s\n' "$(grep -m1 '^> 状态' "$hand" | sed 's/^> *//')"
      printf '下一步   : %s\n' "$(awk '/^## 下一步/{f=1;next} /^## /{f=0} f && NF {print; exit}' "$hand")"
    else
      gap "docs/handoff/$task.md 不存在（CURRENT 指向它）"
      printf '缺少 docs/handoff/%s.md，需人工确认\n' "$task"
    fi
  fi

  sep '4. 交接全文'
  if [ -n "$task" ] && [ -f "$MEM_ROOT/docs/handoff/$task.md" ]; then
    cat "$MEM_ROOT/docs/handoff/$task.md"
  else
    printf '（无可用 handoff）\n'
  fi

  sep '5. 工作区'
  if [ "$(mem_vcs "$MEM_ROOT")" = "git" ]; then
    local st
    st=$(mg -c core.quotePath=false status --short 2>/dev/null)
    if [ -z "$st" ]; then printf '干净，无未提交改动\n'; else printf '%s\n' "$st"; fi
    printf '\n-- git diff --stat --\n'
    mg -c core.quotePath=false diff --stat 2>/dev/null | sed 's/$//' || printf '(无)\n'
  else
    printf '非 git 项目：改用文件快照\n'
    mem_snapshot "$MEM_ROOT" | wc -l | sed 's/^/文件数: /'
  fi

  sep '6. 验证命令'
  printf '%s\n' "$(mem_cfg verify)"

  sep '7. 缺口声明'
  if [ -z "$GAPS" ]; then printf '无\n'; else printf '%s' "$GAPS"; fi

  printf '\n########## end ##########\n'
}

# ---------- end ----------

do_end() {
  local task hand tmp st amp

  if [ -n "$ARG_TASK" ]; then
    task=$ARG_TASK
  elif [ -f "$MEM_ROOT/docs/handoff/CURRENT" ]; then
    task=$(head -1 "$MEM_ROOT/docs/handoff/CURRENT" | tr -d '\r')
  else
    printf '缺少 docs/handoff/CURRENT，需人工确认\n' >&2
    exit 3
  fi
  hand="$MEM_ROOT/docs/handoff/$task.md"

  printf '\n########## %s 收尾草稿 ##########\n' "$PROJ"
  printf '任务     : %s\n' "$task"
  printf 'handoff  : %s\n' "$(show_path "$hand")"
  [ -f "$hand" ] || printf '注意     : 文件不存在，--write 会新建\n'

  printf '\n===== 变更 =====\n'
  if [ "$(mem_vcs "$MEM_ROOT")" = "git" ]; then
    st=$(mg -c core.quotePath=false status --short 2>/dev/null)
    if [ -z "$st" ]; then printf '(工作区干净)\n'; else printf '%s\n' "$st"; fi
    printf '\n-- diff --stat --\n'
    mg -c core.quotePath=false diff --stat 2>/dev/null || printf '(无)\n'
  else
    printf '(非 git 项目，用快照)\n'
    mem_snapshot "$MEM_ROOT" | wc -l | sed 's/^/文件数: /'
  fi

  printf '\n===== 待填的 handoff 段落 =====\n'
  cat <<EOF
## 验证结果
跑了什么命令、输出是什么。没跑就写「未跑」。

## 未决问题

## 下一步
一条，可执行。
EOF

  printf '\n===== check-sync =====\n'
  if [ -x "$MEM_ROOT/scripts/check-sync.sh" ]; then
    "$MEM_ROOT/scripts/check-sync.sh"
    printf 'check-sync 退出码: %s\n' "$?"
  else
    printf 'scripts/check-sync.sh 不存在，跳过（接 L2b 后启用）\n'
  fi

  if [ "$WRITE" = "1" ]; then
    tmp=$(mktemp) || { printf 'mktemp 失败\n' >&2; exit 1; }
    {
      if [ -f "$hand" ]; then cat "$hand"; else printf '# %s\n\n> 状态：进行中\n> 更新：%s\n' "$task" "$(date '+%Y-%m-%d %H:%M')"; fi
      printf '\n---\n\n## 本次收尾（%s）\n\n' "$(date '+%Y-%m-%d %H:%M')"
      printf '变更：\n```\n'
      if [ "$(mem_vcs "$MEM_ROOT")" = "git" ]; then mg -c core.quotePath=false status --short 2>/dev/null; else mem_snapshot "$MEM_ROOT" | wc -l; fi
      printf '```\n'
    } > "$tmp"

    printf '\n===== 将追加的内容 =====\n'
    diff -u "$hand" "$tmp" 2>/dev/null | sed -n '1,60p' || cat "$tmp"
    printf '\n把上面的内容合进 handoff？输入 yes 继续：'
    read -r ans
    if [ "$ans" = "yes" ]; then
      cp "$tmp" "$hand"
      printf '已写入 %s\n' "$hand"
    else
      printf '已取消，%s 未改动\n' "$hand"
      rm -f "$tmp"
      exit 4
    fi
    rm -f "$tmp"
  else
    printf '\n以上为草稿，未写入文件。加 --write 才会追加进 handoff。\n'
  fi
}

case "$MODE" in
  start) do_start ;;
  end)   do_end ;;
  *)     usage 1 ;;
esac
