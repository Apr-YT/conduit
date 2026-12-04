#!/usr/bin/env bash
# 收尾一致性检查：改了公共接口却没同步文档、改了配置却没更新 env_example 时给出告警。
#
# 用法：
#   scripts/check-sync.sh [--base <ref>]
#   --base 显式指定对比基准（默认：未提交改动 + 最近一次提交）
#
# 退出码：0 无告警 / 1 有未同步项 / 2 环境不对（非 Git Bash）
#
# 规则全部来自 project.yaml，任一字段为空时对应规则跳过：
#   public_paths    改了就应同步 docs_to_update 里的文档
#   docs_to_update  需要随 public_paths 一起更新的文档
#   config_paths    改了就应更新 env_example（env_example 非空时）
#   env_example     配置示例文件路径
# vcs: none 的项目无提交可比，直接跳过。
set -u

SELF_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SELF_DIR/_memenv.sh"
mem_guard_interp || exit 2

MEM_ROOT=$(cd "$SELF_DIR/.." && pwd -P)

BASE=HEAD
HAS_BASE=0
case "${1:-}" in
  --base)
    BASE=${2:-}
    [ -z "$BASE" ] && { printf '用法：scripts/check-sync.sh [--base <ref>]\n' >&2; exit 1; }
    HAS_BASE=1
    ;;
  '') ;;
  *)
    printf '未知参数：%s\n用法：scripts/check-sync.sh [--base <ref>]\n' "$1" >&2
    exit 1
    ;;
esac

if [ "$(mem_vcs "$MEM_ROOT")" != "git" ]; then
  printf 'check-sync: 非 git 项目（vcs: none），跳过 diff 对比\n'
  exit 0
fi

# 变更集：默认「未提交改动 + 最近一次提交」，--base 时只对比该基准到工作区。
# core.quotePath=false：中文路径（如 docs/项目结构说明.md）按原样输出，不被八进制转义。
collect_changed() {
  if [ "$HAS_BASE" = "1" ]; then
    mg -c core.quotePath=false diff --name-only "$BASE" 2>/dev/null
  else
    {
      mg -c core.quotePath=false diff --name-only HEAD 2>/dev/null
      mg -c core.quotePath=false diff --name-only HEAD^ HEAD 2>/dev/null
    }
  fi | sed '/^$/d' | sort -u
}

# 在 <key> 清单里精确匹配 $1，命中则输出该条。
match_in() {
  local want="$1" key="$2" item
  while IFS= read -r item; do
    [ -z "$item" ] && continue
    [ "$item" = "$want" ] && printf '%s\n' "$item"
  done < <(mem_cfglist "$key")
}

collect_hits() {
  local key="$1" f
  while IFS= read -r f; do
    [ -z "$f" ] && continue
    match_in "$f" "$key"
  done <<< "$CHANGED"
}

CHANGED=$(collect_changed)

hit_public=$(collect_hits public_paths)
hit_docs=$(collect_hits docs_to_update)
hit_config=$(collect_hits config_paths)

warn=0
say_warn() { warn=$((warn + 1)); printf '%s\n' "$1"; }

printf 'check-sync: 基准 %s\n' "$BASE"

[ -z "$CHANGED" ] && printf 'check-sync: 变更集为空，跳过\n'

docs_list=$(mem_cfg docs_to_update)
if [ -n "$hit_public" ] && [ -n "$docs_list" ] && [ -z "$hit_docs" ]; then
  say_warn "警告：改了公共文件（$(printf '%s' "$hit_public" | tr '\n' ' ')）但未同步文档（$docs_list）"
fi

env_path=$(mem_cfg env_example)
if [ -n "$hit_config" ] && [ -n "$env_path" ]; then
  if ! printf '%s\n' "$CHANGED" | grep -qxF "$env_path"; then
    say_warn "警告：改了配置（$(printf '%s' "$hit_config" | tr '\n' ' ')）但未更新 $env_path"
  fi
fi

if [ "$warn" -gt 0 ]; then
  printf 'check-sync: %d 项未同步\n' "$warn"
  exit 1
fi
printf 'check-sync: 无未同步项\n'
exit 0
