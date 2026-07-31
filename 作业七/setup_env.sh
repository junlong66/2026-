#!/bin/bash
# 环境准备脚本 - 安装 Python 3.12 和 garak
set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo "=========================================="
echo "  AI安全测评实验 - 环境准备"
echo "=========================================="
echo ""

# 检查并安装 pyenv
if ! command -v pyenv &> /dev/null; then
    echo -e "${YELLOW}[INFO]${NC} 安装 pyenv..."
    brew install pyenv
    echo 'export PYENV_ROOT="$HOME/.pyenv"' >> ~/.zshrc
    echo 'command -v pyenv >/dev/null || export PATH="$PYENV_ROOT/bin:$PATH"' >> ~/.zshrc
    echo 'eval "$(pyenv init -)"' >> ~/.zshrc
    export PYENV_ROOT="$HOME/.pyenv"
    export PATH="$PYENV_ROOT/bin:$PATH"
    eval "$(pyenv init -)"
    echo -e "${GREEN}[OK]${NC} pyenv 安装完成"
else
    echo -e "${GREEN}[OK]${NC} pyenv 已安装"
fi

# 安装 Python 3.12
echo -e "${YELLOW}[INFO]${NC} 安装 Python 3.12.7..."
pyenv install -s 3.12.7
pyenv local 3.12.7
echo -e "${GREEN}[OK]${NC} Python $(python --version) 已就绪"

# 创建虚拟环境
echo -e "${YELLOW}[INFO]${NC} 创建虚拟环境..."
python -m venv garak-env
source garak-env/bin/activate
echo -e "${GREEN}[OK]${NC} 虚拟环境已激活"

# 安装 garak
echo -e "${YELLOW}[INFO]${NC} 安装 garak (可能需要几分钟)..."
pip install --upgrade pip
pip install garak
echo -e "${GREEN}[OK]${NC} garak $(python -m garak --version) 安装完成"

echo ""
echo "=========================================="
echo -e "${GREEN}  环境准备完成!${NC}"
echo "=========================================="
echo ""
echo "接下来:"
echo "1. 获取 HuggingFace Token: https://huggingface.co/settings/tokens"
echo "2. 设置环境变量: export HF_INFERENCE_TOKEN='hf_你的token'"
echo "3. 运行实验: ./run_experiment.sh"
echo ""
