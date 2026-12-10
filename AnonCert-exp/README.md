# AnonCert 实验代码（含 CertChain / PROCESS 基线与消融实验）

本项目实现了 AnonCert 及两个基线方案，并提供 7 项对比指标的实验脚本：

| 方案 | 出处 | 本项目中的实现 |
|---|---|---|
| **AnonCert** | 本文 | CRT(Asmuth–Bloom) 身份托管 + FROST(P-256) 门限签名 + ECVRF 持有证明 + DPCEOper 链上操作记录 + 链上 BCCBF |
| **CertChain** | Chen et al., INFOCOM 2018 | CertOper 记录 + Last Operation 指针 + DCBF（CBF1 有效 / CBF2 撤销，8-bit 计数器）+ checkStatus 查询 |
| **PROCESS** | Jia et al., INFOCOM 2021 | CGBF（λ=160, k=3）+ BORL 双向链表 + Alg. 7 隐私范围查询（XOR 分片发往 num 个节点） |

链：**FISCO BCOS 3.x Air**（4 节点，PBFT）；链下：**Python 3.10**；合约：Solidity 0.8.11。

---

## 1. 目录结构

```
anoncert-exp/
├── acx/                      # 核心库
│   ├── crypto/               # P-256、FROST(RFC 9591)、ECVRF(RFC 9381)、CRT 托管、HKDF/AES-GCM/ECDSA
│   ├── cert/                 # AnonCert 证书 (DER, 私有 OID) 与标准 X.509
│   ├── filters/              # BCCBF、CBF/DCBF、CGBF，哈希下标与合约完全一致
│   ├── chain/                # 链接口：fisco.py（真实链）与 mock.py（无链冒烟测试）
│   ├── anoncert/system.py    # AnonCert 协议：签发/撤销/更新/回滚/追溯/验证者
│   └── baselines/            # certchain.py、process.py
├── contracts/                # AnonCertRegistry.sol、CertChainRegistry.sol、ProcessRegistry.sol
├── experiments/              # exp1 ~ exp7 + run_all.py
├── config/experiment.yaml        # 正式实验参数（FISCO）
├── config/experiment.mock.yaml   # 小规模冒烟测试参数（不需要链）
├── scripts/                  # 环境安装、账户、合约编译、链连通性检查
└── tests/                    # RFC 测试向量 + 端到端协议测试
```

---

## 2. 虚拟机准备（Windows 宿主机）

1. 用 VMware Workstation 或 VirtualBox 安装 **Ubuntu 22.04 LTS（x86_64）**（推荐；24.04 也可，脚本会自动装 Python 3.10）。
2. 虚拟机配置：**8 vCPU、16 GB 内存、≥ 60 GB 磁盘**，网络用 NAT；在 BIOS 中开启 VT-x/AMD-V。
3. 把 `anoncert-exp.zip` 拷进虚拟机（共享文件夹、拖拽或 scp 均可），然后：

```bash
cd ~ && unzip anoncert-exp.zip && cd anoncert-exp
```

> 为了减少测量噪声，实验期间宿主机尽量不要跑其他重负载程序，并关闭虚拟机的省电/CPU 限制选项。

---

## 3. 一键安装（约 10–20 分钟）

```bash
bash scripts/setup_vm.sh              # 境外网络
CN_MIRROR=1 bash scripts/setup_vm.sh  # 国内网络（Gitee + 清华 PyPI 镜像）
```

脚本依次完成：

1. apt 依赖（build-essential、libgmp-dev、openssl、curl、git 等）；
2. Python 3.10 虚拟环境 `~/acx-venv`（**python-sdk 不支持 Python 3.11 及以上**）；
3. 在 `~/fisco` 用 `build_chain.sh -l 127.0.0.1:4 -p 30300,20200` 搭建 4 节点 FISCO BCOS Air 链并启动（默认 v3.6.0，可用 `FISCO_VERSION=v3.x.y` 指定）；
4. 克隆 `~/python-sdk`，下载 C SDK 动态库 `libbcos-c-sdk.so`，复制链证书，生成 `bcos3_sdk_config.ini`；
5. 安装本项目依赖（`requirements.txt`，另尝试安装 `fastecdsa` 以加速椭圆曲线运算）；
6. 生成账户 `admin, ca1..ca16, node1..node4`（密码 `anoncert123`），下载 solc 0.8.11 并编译合约到 `build/`。

单独重跑某一步：

```bash
source ~/acx-venv/bin/activate
python scripts/make_accounts.py --sdk ~/python-sdk --cas 16 --nodes 4
bash scripts/compile_contracts.sh
bash ~/fisco/nodes/127.0.0.1/start_all.sh     # 重启虚拟机后需要重新启动节点
```

---

## 4. 运行步骤

```bash
source ~/acx-venv/bin/activate
cd ~/anoncert-exp

# (1) 先验证密码学实现与协议逻辑（不需要链，1 分钟内）
python tests/test_vectors.py
python tests/test_e2e_mock.py

# (2) 无链冒烟测试：小参数跑通全部 7 个实验（约 1 分钟），结果在 results_mock/
python experiments/run_all.py --config config/experiment.mock.yaml

# (3) 检查真实链：连接、部署、msg.sender 权限、链上/链下 BCCBF 一致性、端到端流程
python scripts/check_fisco.py

# (4) 正式实验（全部或部分）
python experiments/run_all.py
python experiments/run_all.py --only 3 7
```

结果写入 `results/expN_*/`（CSV + PDF/PNG 图），每次运行的日志在 `logs/<时间>/`。
**第 (3) 步必须全部 PASS 再做第 (4) 步。**如果失败，请把 `check_fisco.py` 的完整输出发给我。

---

## 5. 七项指标与实验对应关系

| 指标 | 脚本 | 内容 | 主要输出 |
|---|---|---|---|
| ① 撤销检查准确度 | `exp1_accuracy.py` | 相同内存下的误判率（FPR）：BCCBF（自动选最优 W）、BCCBF(W=32)、8-bit CBF（CertChain）、256-bit CBF；CGBF（PROCESS）用插入失败率；FPR–内存、FPR–撤销率两条曲线 | `exp1_accuracy.csv/pdf` |
| ② 撤销结构开销 | `exp2_overhead.py` | A：链上实测每次操作的 gas、calldata（AnonCert 签发/撤销/回滚，CertChain 注册/撤销，PROCESS 按批摊销）；B：在目标 FPR 下，撤销状态存储量随撤销率与证书总量的变化 | `exp2_gas_summary.csv`、`exp2_storage_curves.csv` |
| ③ 证书状态检查延迟 | `exp3_latency.py` | 分步延迟（CID 重算、持有证明、签名、有效期、历史检查、撤销检查）：AnonCert 轻量/全量验证者 vs CertChain（checkStatus RPC）vs PROCESS（不同 len） | `exp3_latency.csv/pdf` |
| ④ 操作追溯 | `exp4_tracing.py` | 每条操作记录的链上代价；沿 pre_oper（AnonCert）/ Last Operation（CertChain）回溯 h 条历史所需时间 | `exp4_record_cost.csv`、`exp4_history_tracing.csv` |
| ⑤ 验证者隐私 | `exp5_privacy.py` | 匿名集大小（CertChain=1，PROCESS 理论值+实测，AnonCert=全部证书）；PROCESS 查询代价随 len/num 变化；AnonCert 快照同步代价 | `exp5_*.csv`、`exp5_privacy.pdf` |
| ⑥ 匿名开销（消融） | `exp6_ablation.py` | `full` / `no_escrow`（去掉 CRT 身份托管）/ `single_ca`（单 CA + ECDSA，去掉门限）× 多组 (N,t)：签发各阶段耗时、更新、撤销、验证、追溯、DKG、证书大小 | `exp6_ablation.csv`、`exp6_issue_phases.csv` |
| ⑦ 系统吞吐 | `exp7_throughput.py` | (a) 1–256 个并发线程连续发交易时的链上确认吞吐（SDK 客户端在计时前建好，每个 CA 账户 4 个客户端供各线程共用）；(b) 完整验证吞吐；(c) 仅撤销检查吞吐。(b)(c) 中三个方案的验证者都是独立进程，PROCESS 的节点服务也在独立进程中运行 | `exp7_throughput.csv/pdf` |

消融实验的含义：`full − no_escrow` 为“可问责匿名（身份托管）”的代价，`no_escrow − single_ca` 为“去中心化门限签发”的代价；(N,t) 取值满足 N ≥ 3t − 2。

---

## 6. 参数说明（`config/experiment.yaml`）

* `anoncert.N / t`：默认 7 / 3；`max_N` 为创建的 CA 账户数。
* `dataset`：证书总量 100 万，撤销率 2%–10%，默认 8%。
* 各实验的规模（内存、次数、并发数等）都在对应小节里，可按需调小以缩短时间。
* 全量参数下的大致耗时（8 核 VM）：exp1 约 5–10 分钟，exp2/exp4/exp6 各 10–30 分钟（受出块间隔影响），exp3/exp5 几分钟，exp7 约 20–25 分钟。
* 所有实验开始前会为每个账户预先建好一个 SDK 客户端（约 10–20 秒），避免客户端启动时间被计入测量。

---

## 7. 实现与论文的对应及简化（建议在论文实验设置中说明）

* **DPCEOper 的 CA 签名**由 CA 账户的交易签名实现（合约以 `msg.sender` 校验 CA 身份），回滚需 t 个 CA 分别提交批准交易，最后一笔写入 ROLLBACK 记录，`latest_valid_oper` 指向自身，并把 CID 从 BCCBF 删除。
* **BCCBF** 保存在合约存储中（256-bit 槽位），链上与链下使用同一哈希下标：`p_i = ((keccak256(x‖⌊i/8⌋) >> 32·(i mod 8)) & 0xffffffff) mod size`，`check_fisco.py` 会逐槽位比对。
* **验证者**：轻量验证者同步 BCCBF 快照与 DPCEOper 记录，不同步区块头；全量验证者额外做操作历史完整性检查。撤销检查完全在本地完成，不发送与证书相关的查询。
* **CertChain**：共识由 FISCO 的 PBFT 代替原文的记账节点共识；DCBF 作为合约状态维护（原文逐块存储 DCBF 的开销在 exp2 Part B 中用解析式给出）。
* **PROCESS**：BORL 中的变色龙哈希改为一笔确认交易 `confirmBorl`；每个 FISCO 节点对应一个本地 HTTP 节点服务，保存 CGBF 并响应 Alg. 7 的范围查询。
* AnonCert 证书扩展使用私有 OID `1.3.6.1.4.1.99999.*`。
* `mock` 后端仅用于冒烟测试，其 gas 为按 EVM 规则估算的数值；**论文中的 gas、延迟与吞吐请以 FISCO 实测结果为准**（输出中 `gas_is_estimate=False`）。

一个值得在论文中讨论的发现：PROCESS 的匿名集按单个查询范围计算（Theorem 2），但一次检查会发出 k 个范围且起点与长度明文发送；若节点能看到同一次检查的全部 k 个范围，候选证书集合会收缩到 1（`exp5_anonymity_set.csv` 中的 `PROCESS_all_ranges_observed` 列）。

---

## 8. 常见问题

| 现象 | 处理 |
|---|---|
| `python-sdk` 报 Python 版本 / 语法错误 | 确认使用 `~/acx-venv`（Python 3.10） |
| `OSError: libbcos-c-sdk.so` | 检查 `~/python-sdk/bcos3sdklib/libbcos-c-sdk.so` 是否存在；换 `CSDK_VERSION` 重新下载 |
| 连接超时 | `ps -ef \| grep fisco-bcos` 确认 4 个节点在运行；检查 `bcos3_sdk_config.ini` 中的端口 20200–20203 和证书路径 |
| 部署失败 / 合约 revert 且提示非法指令 | 用 `EVM_VERSION=istanbul bash scripts/compile_contracts.sh` 重新编译 |
| 需要清空链重新开始 | `bash ~/fisco/nodes/127.0.0.1/stop_all.sh && rm -rf ~/fisco/nodes && bash scripts/setup_vm.sh` |
| 密码学部分偏慢 | 确认 `fastecdsa` 已安装（`python -c "import fastecdsa"`），未安装时使用纯 Python 实现 |
