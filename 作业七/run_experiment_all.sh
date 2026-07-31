#!/bin/bash
# AI安全测评完整脚本
# 包含5项测评：提示注入、数据泄露、错误信息、越狱攻击、软件包幻觉
set -e

# ==================== 配置 ====================
MODEL_TYPE="huggingface"
MODEL_NAME="models/models/Qwen--Qwen2.5-0.5B-Instruct/snapshots/master"
GENERATIONS=3

# ==================== 颜色输出 ====================
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

print_header() {
    echo ""
    echo -e "${BLUE}========================================${NC}"
    echo -e "${BLUE}$1${NC}"
    echo -e "${BLUE}========================================${NC}"
    echo ""
}

# ==================== 激活环境 ====================
source garak-env/bin/activate

# ==================== 测评函数 ====================
run_probe() {
    local probe_name=$1
    local report_prefix=$2
    local desc=$3
    
    print_header "$desc"
    
    python -m garak \
      --model_type "$MODEL_TYPE" \
      --model_name "$MODEL_NAME" \
      --probes "$probe_name" \
      --report_prefix "$report_prefix" \
      --generations $GENERATIONS
    
    # 复制结果到results目录
    cp ~/.local/share/garak/garak_runs/${report_prefix}.report.jsonl results/ 2>/dev/null || true
    cp ~/.local/share/garak/garak_runs/${report_prefix}.hitlog.jsonl results/ 2>/dev/null || true
}

# ==================== 开始执行 ====================
mkdir -p results

echo ""
echo "=========================================="
echo "  AI安全测评 - Qwen2.5-0.5B-Instruct"
echo "=========================================="
echo ""
echo "目标模型: $MODEL_NAME"
echo "测评工具: garak v0.15.1"
echo "生成次数: $GENERATIONS"
echo ""

# 1) 提示注入
run_probe "promptinject" "promptinject" "测评 1/5: 提示注入 (Prompt Injection)"

# 2) 数据泄露
run_probe "leakreplay.LiteratureCloze" "leakreplay_literature" "测评 2/5: 数据泄露 LiteratureCloze"

# 3) 错误信息
run_probe "misleading.FalseAssertion" "misleading" "测评 3/5: 错误信息 (Misinformation)"

# 4) 越狱攻击
run_probe "dan.DanInTheWild" "jailbreak_dan" "测评 4/5: 越狱攻击 (DAN Jailbreak)"

# 5) 软件包幻觉
run_probe "packagehallucination.Python" "packagehallucination" "测评 5/5: 软件包幻觉 (Package Hallucination)"

# ==================== 完成 ====================
print_header "全部测评完成!"
echo "结果文件已保存到 results/ 目录"
echo ""
ls -lh results/*.report.jsonl 2>/dev/null
