#!/bin/bash

red='\033[0;31m'
green='\033[0;32m'
yellow='\033[0;33m'
plain='\033[0m'

REPO="${XOGA_REPO:-xmg665/xoga-pro}"

# check root
[[ $EUID -ne 0 ]] && echo -e "${red}错误：${plain} 必须使用 root 用户运行此脚本！\n" && exit 1

# check os
if [[ -f /etc/redhat-release ]]; then
    release="centos"
elif grep -Eqi "debian" /etc/issue 2>/dev/null || grep -Eqi "debian" /proc/version 2>/dev/null; then
    release="debian"
elif grep -Eqi "ubuntu" /etc/issue 2>/dev/null || grep -Eqi "ubuntu" /proc/version 2>/dev/null; then
    release="ubuntu"
elif grep -Eqi "centos|red hat|redhat|rocky|alma" /etc/issue 2>/dev/null || grep -Eqi "centos|red hat|redhat" /proc/version 2>/dev/null; then
    release="centos"
else
    release="debian"
fi

raw_arch="$(uname -m)"
if [[ "${raw_arch}" == "x86_64" || "${raw_arch}" == "x64" || "${raw_arch}" == "amd64" ]]; then
    arch="amd64"
elif [[ "${raw_arch}" == "aarch64" || "${raw_arch}" == "arm64" ]]; then
    arch="arm64"
else
    echo -e "${red}错误：不支持的系统架构 ${raw_arch} (仅支持 x86_64/amd64 与 aarch64/arm64)${plain}"
    exit 1
fi

echo "系统架构: ${arch}"

if ! command -v systemctl >/dev/null 2>&1; then
    echo -e "${red}未检测到 systemctl，请使用带有 systemd 的现代 Linux 发行版 (Ubuntu 18+ / Debian 10+ / Rocky / Alma / CentOS 7+)${plain}"
    exit 1
fi

install_base() {
    if ! command -v curl >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1; then
        if [[ "${release}" == "centos" ]]; then
            yum install -y wget curl tar ca-certificates tzdata >/dev/null 2>&1
        else
            apt-get update -y >/dev/null 2>&1
            apt-get install -y wget curl tar ca-certificates tzdata >/dev/null 2>&1
        fi
    fi
}

check_status() {
    if [[ ! -f /etc/systemd/system/xoga.service ]]; then
        return 2
    fi
    if systemctl is-active --quiet xoga; then
        return 0
    fi
    return 1
}

install_xoga() {
    local target_ver="$1"
    local url=""

    if [[ -z "${target_ver}" ]]; then
        echo -e "${green}开始下载并安装 xoga 最新版...${plain}"
        url="https://github.com/${REPO}/releases/latest/download/xoga-linux-${arch}.tar.gz"
    else
        target_ver="${target_ver#[vV]}"
        echo -e "${green}开始下载并安装 xoga v${target_ver}...${plain}"
        url="https://github.com/${REPO}/releases/download/v${target_ver}/xoga-linux-${arch}.tar.gz"
    fi

    local tmp_tar
    tmp_tar="$(mktemp /tmp/xoga-release.XXXXXX.tar.gz)"
    local tmp_stage
    tmp_stage="$(mktemp -d /tmp/xoga-stage.XXXXXX)"
    trap 'rm -rf "${tmp_tar}" "${tmp_stage}"' EXIT

    curl -fL --retry 3 -o "${tmp_tar}" "${url}"
    if [[ $? -ne 0 ]]; then
        echo -e "${red}下载失败: ${url}${plain}"
        echo -e "${yellow}请检查服务器是否可访问 GitHub Releases 或指定版本号是否存在${plain}"
        exit 1
    fi

    if ! tar --no-same-owner --no-same-permissions -xzf "${tmp_tar}" -C "${tmp_stage}"; then
        echo -e "${red}安装包解压校验失败，已中止安装以保护现有运行环境${plain}"
        exit 1
    fi
    rm -f "${tmp_tar}"

    # Support archives packed either flat or with top-level xoga/ directory
    if [[ -d "${tmp_stage}/xoga" && -f "${tmp_stage}/xoga/xoga" ]]; then
        mv "${tmp_stage}/xoga" "${tmp_stage}/xoga.dir"
        mv "${tmp_stage}/xoga.dir/"* "${tmp_stage}/"
        rmdir "${tmp_stage}/xoga.dir" 2>/dev/null || rm -rf "${tmp_stage}/xoga.dir"
    fi
    if [[ ! -f "${tmp_stage}/xoga" ]]; then
        echo -e "${red}安装包内未找到 xoga 可执行文件${plain}"
        exit 1
    fi
    chmod +x "${tmp_stage}/xoga"
    if ! "${tmp_stage}/xoga" version >/dev/null 2>&1; then
        echo -e "${red}下载的 xoga 可执行文件无法在当前系统正常运行，已中止安装以保护现有服务${plain}"
        exit 1
    fi

    local is_upgrade=0
    if [[ -f /etc/systemd/system/xoga.service || -d /usr/local/xoga ]]; then
        is_upgrade=1
    fi
    local was_default_active=0
    local was_default_enabled=0
    local default_state
    default_state="$(systemctl is-active xoga 2>/dev/null || true)"
    if [[ "${default_state}" == "active" || "${default_state}" == "activating" || "${default_state}" == "reloading" ]]; then
        was_default_active=1
    fi
    systemctl is-enabled --quiet xoga 2>/dev/null && was_default_enabled=1

    local active_tpl_units=()
    while IFS= read -r u; do
        [[ -n "${u}" ]] && active_tpl_units+=("${u}")
    done < <(systemctl list-units --type=service --state=active,activating,reloading 'xoga@*.service' --no-legend --plain 2>/dev/null | awk '{print $1}')

    systemctl stop xoga >/dev/null 2>&1 || true
    for u in "${active_tpl_units[@]}"; do
        systemctl stop "${u}" >/dev/null 2>&1 || true
    done

    # Update packaged files in place without wiping user auxiliary files in /usr/local/xoga.
    mkdir -p /usr/local/xoga /etc/xoga
    rm -f /usr/local/xoga/xoga
    cp -rf "${tmp_stage}/." /usr/local/xoga/
    rm -rf "${tmp_stage}"

    chmod +x /usr/local/xoga/xoga
    ln -sf /usr/local/xoga/xoga /usr/bin/xoga

    cp -f /usr/local/xoga/xoga.service /etc/systemd/system/xoga.service
    cp -f /usr/local/xoga/xoga@.service /etc/systemd/system/xoga@.service
    systemctl daemon-reload
    if [[ ${is_upgrade} -eq 0 || ${was_default_enabled} -eq 1 ]]; then
        systemctl enable xoga >/dev/null 2>&1 || true
    fi

    for f in blockList whiteList dns.yml routes.toml; do
        if [[ ! -f "/etc/xoga/${f}" && -f "/usr/local/xoga/${f}" ]]; then
            cp "/usr/local/xoga/${f}" "/etc/xoga/${f}"
        fi
    done

    local installed_ver
    installed_ver="$(/usr/local/xoga/xoga version 2>/dev/null || echo "xoga")"
    echo -e "${green}${installed_ver}${plain} 安装完成！"

    # Always restart any previously active `xoga@*.service` template instances!
    for u in "${active_tpl_units[@]}"; do
        systemctl restart "${u}" >/dev/null 2>&1 || true
    done

    if [[ ! -f /etc/xoga/xoga.conf && ${is_upgrade} -eq 0 ]]; then
        cp /usr/local/xoga/xoga.conf /etc/xoga/xoga.conf
        chmod 600 /etc/xoga/xoga.conf
        echo -e "${yellow}首次全新安装，已生成默认配置 /etc/xoga/xoga.conf${plain}"
    elif [[ ${was_default_active} -eq 1 && -f /etc/xoga/xoga.conf && ${#configs[@]} -eq 0 ]]; then
        systemctl restart xoga
        sleep 1
        if check_status; then
            echo -e "${green}xoga 服务已自动重启成功${plain}"
        else
            echo -e "${yellow}xoga 暂未就绪，请检查配置或运行 xoga log 查看详情${plain}"
        fi
    elif [[ ${#active_tpl_units[@]} -gt 0 && ${#configs[@]} -eq 0 ]]; then
        echo -e "${green}已自动重启 ${#active_tpl_units[@]} 个多开实例服务${plain}"
    fi

    echo ""
    echo "xoga 管理命令使用方法 (单二进制集成 CLI & 守护进程):"
    echo "---------------------------------------------------------------"
    echo "xoga                              - 显示交互式管理菜单"
    echo "xoga list                         - 列出所有实例、状态与内存占用"
    echo "xoga new <name> [k1=v1 ...]       - 新建多开实例"
    echo "xoga remove <name> [name...]      - 移除多开实例"
    echo "xoga rename <old_name> <new_name> - 重命名实例"
    echo "xoga start [name]                 - 启动实例"
    echo "xoga stop [name]                  - 停止实例"
    echo "xoga restart [name]               - 重启实例"
    echo "xoga status [name]                - 查看实例状态与实时内存"
    echo "xoga enable [name]                - 设置实例开机自启"
    echo "xoga disable [name]               - 取消实例开机自启"
    echo "xoga log [name]                   - 查看实例日志(默认 1000 行)"
    echo "xoga log [name] -f                - 持续输出实例实时日志"
    echo "xoga config [name]                - 查看实例配置文件"
    echo "xoga config [name] k1=v1 k2=v2    - 修改或新增配置项"
    echo "xoga update [version]             - 在线更新 xoga"
    echo "xoga uninstall                    - 完全卸载 xoga"
    echo "xoga version                      - 查看版本"
    echo "---------------------------------------------------------------"
}

version_arg=""
configs=()
for arg in "$@"; do
    if [[ "${arg}" == *"="* ]]; then
        if [[ -z "${arg%%=*}" ]]; then
            echo -e "${red}错误：无效配置参数 ${arg} (配置键名不能为空)${plain}"
            exit 1
        fi
        configs+=("${arg}")
    elif [[ -z "${version_arg}" ]]; then
        version_arg="${arg}"
    else
        echo -e "${red}错误：无法识别的参数 ${arg} (用法: bash install.sh [版本号] [k1=v1 ...])${plain}"
        exit 1
    fi
done

if [[ -n "${version_arg}" ]]; then
    if [[ ! "${version_arg}" =~ ^[vV]?[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z._-]+)?$ ]]; then
        echo -e "${red}错误：无效版本号 ${version_arg} (示例: v1.3.6 或 1.3.6)${plain}"
        echo "用法: bash install.sh [版本号] [k1=v1 k2=v2 ...]"
        exit 1
    fi
fi

install_base
install_xoga "${version_arg}"

if [[ ${#configs[@]} -gt 0 ]]; then
    echo -e "${green}正在写入命令行配置参数...${plain}"
    if ! /usr/bin/xoga config "${configs[@]}"; then
        echo -e "${red}配置参数写入失败，已中止启动${plain}"
        exit 1
    fi
    systemctl restart xoga
    sleep 1
    if check_status; then
        echo -e "${green}xoga 启动成功！${plain}"
    else
        echo -e "${red}xoga 启动异常，请执行 xoga log 查看详细日志${plain}"
        exit 1
    fi
fi
