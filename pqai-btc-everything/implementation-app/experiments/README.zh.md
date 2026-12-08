# PQSB + 硬件钱包联合签名：两个 regtest 原型

> English: [README.md](README.md).
>
> **实验性质。** 这里的代码不属于 `qsb2`，没有改动 `qsb2` 的任何文件，也没有改动锁脚本。硬件钱包是用 Python 模拟的，派生方法未经审计。仅用于 regtest。

| 文件 | 模式 | 覆盖的步骤 |
|---|---|---|
| [`hw_cosign_regtest.py`](hw_cosign_regtest.py) | SegWit PQSB（P2WSH，带 pins） | 建锁、出金 |
| [`hw_cosign_legacy_regtest.py`](hw_cosign_legacy_regtest.py) | Legacy PQSB（裸脚本，四个组件） | 建锁、**存款与入金**、出金 |
| [`seedsigner_host.py`](seedsigner_host.py) | SegWit PQSB，设备端为 **SeedSigner 的代码** | 建锁、出金；见第 8 节 |

Legacy 原型复用了 SegWit 原型里的 `Stream`（确定性派生）。

## 1. 目标

在 PQSB 里，谁拿到锁的全部秘密，谁就能把币转到任何地方。可是出金要做大量搜索，搜索又必须用到这些秘密，硬件钱包的单片机算不动。所以秘密迟早要交给一台电脑。

原型的做法是把职责拆开：

| 威胁 | 由什么挡住 |
|---|---|
| 量子计算机（Shor 算法） | PQSB 谜题本身（每次尝试的伪造概率不超过界：SegWit 80 级为 2^-80，Legacy 124 级为 2^-124） |
| 电脑被入侵 | 硬件钱包的普通 ECDSA 签名，加上在设备上确认收款地址和金额 |

## 2. 为什么不用改脚本

两种模式的脚本里**本来就有**一个普通签名：

| 模式 | 已有的检查 | 签名覆盖的 sighash | 操作数 |
|---|---|---|---|
| SegWit | 脚本末尾 `<key> OP_CHECKSIG` | BIP143，scriptCode 为最后一个 OP_CODESEPARATOR 之后的部分 | 所有等级都是 **201**，已到上限 |
| Legacy | 脚本开头 `OP_DEPTH <57> OP_EQUALVERIFY <key> OP_CHECKSIGVERIFY` | 传统 sighash，scriptCode 为整段脚本去掉 OP_CODESEPARATOR | 199（等级 124） |

SegWit 版已经没有余量再加操作码。所以两个原型都**只改变由谁持有这把密钥**：`qsb2` 原本把它和秘密一起存进 `LOCK.json`，现在改由硬件从种子派生、自己保管。两个原型都验证过，只用公开数据拼出的脚本和 `qsb2` 原版逐字节一致（SegWit 1,985 字节；Legacy 9,987 字节）。

## 3. 角色与流程

### 设备（模拟的硬件钱包）
- 只保存一个种子。每把锁的所有秘密都从"种子 + 锁编号"用 HMAC-SHA512 流**单向**派生：
  - SegWit：79 个秘密标量和普通密钥；
  - Legacy：四组秘密标量、206 个列表秘密、联合签名密钥和存款密钥。
- 派生规则照搬 `qsb2` 的 `generate`：分格布置、窗口不重叠；Legacy 还要求承诺不能被解析成严格 DER 签名、彼此不重复。
- 因为是单向派生，即使量子计算机算出了其中一把签名私钥，也反推不出种子或其他秘密。

### 流程

```
建锁   设备 ──(承诺 + 公钥)──▶ 电脑拼出脚本 ──▶ 设备登记 sha256(脚本)
存款   任意钱包 ──▶ 设备的 P2WPKH 存款地址                      （仅 Legacy）
入金   电脑构造入金交易 ──▶ 设备核对后签名                      （仅 Legacy）
       SegWit：任意钱包直接付给 P2WSH 地址
出金   用户在设备上确认收款地址和金额 ──▶ 设备导出秘密
       电脑搜索 ──▶ 交回没有普通签名的交易
       设备重新计算 sighash、核对后签名 ──▶ 广播
```

### 设备签名前检查什么

| 时机 | 检查项 |
|---|---|
| 入金（Legacy） | 只有一个输入（存款）；输出 0 是**已登记**的锁脚本（设备拿到完整脚本后自己算哈希比对）；其余输出只能去用户确认的找零地址；手续费不超过用户确认的上限 |
| 出金 | 脚本已登记；输出与用户确认的完全一致；脚本里的公钥是设备自己的；sighash 由设备从交易重新计算，不采用电脑给的值 |

## 4. 怎样运行

在 `implementation-app` 目录下运行，需要 Bitcoin Core 的 `bitcoind`，并先构建 `solver/`：

```sh
export BITCOIN_BIN=/opt/homebrew/bin
python3 experiments/hw_cosign_regtest.py --test-limits --python   # SegWit，测试参数，几秒钟
python3 experiments/hw_cosign_regtest.py --level 64               # SegWit 正式参数
python3 experiments/hw_cosign_regtest.py --level 80
python3 experiments/hw_cosign_legacy_regtest.py --D 58            # Legacy，低难度长度，几秒钟
python3 experiments/hw_cosign_legacy_regtest.py                   # Legacy 124，正式长度（D=56）
```

每次运行都会启动一个临时的 regtest 节点，结束后自动删除。

## 5. 结果（本机 macOS，Apple Silicon，2026-12-06）

### SegWit

| 情形 | 测试参数 | 64 | 80 |
|---|---|---|---|
| D. 正常出金，设备签名 | 共识库通过、交易池接受、已挖出 | 同左 | 同左 |
| A. 电脑用自己的密钥代替设备签名 | 共识库拒绝、交易池拒绝 | 同左 | 同左 |
| B. 电脑拿着秘密，重新搜出一笔转给自己的交易 | 搜得出来；设备拒签 | 同左 | 同左（约 135 亿次尝试后搜出） |
| C. 把设备对正常交易的签名挪到这笔转给自己的交易上 | 共识库拒绝、交易池拒绝 | 同左 | 同左 |
| 用时 | 秒级 | 约 7 秒 | 约 4 分钟 |
| 出金大小 | 1,061 vB | 1,061 vB | 1,060 vB |

### Legacy（等级 124）

| 情形 | D=58 | D=56（正式） |
|---|---|---|
| F0. 正常入金，设备签名 | 共识库通过；交易池拒绝（`scriptpubkey`，裸输出本来就是非标准）；10,108 vB，手续费 40,748 sats | 同左 |
| F1. 电脑把输出 0 换成另一把锁 | 设备拒签 | 同左 |
| F2. 电脑把找零改成自己的地址 | 设备拒签 | 同左 |
| F3. 电脑把大部分存款留作手续费 | 设备拒签 | 同左 |
| F4. 电脑用自己的密钥签入金 | 共识库拒绝 | 同左 |
| D. 正常出金，设备签名 | 共识库通过，`generateblock` 已挖出 | 同左，搜索用了 29–50 秒 |
| A. 出金时电脑用自己的密钥代替设备签名 | 共识库拒绝，在脚本第 38 字节处失败 | 同左 |
| B. 电脑搜出一笔转给自己的交易 | 设备拒签 | 同左（11 秒搜出） |
| C. 把设备的签名挪到这笔转给自己的交易上 | 共识库拒绝 | 同左 |

Legacy 的出金也是非标准交易（`scriptsig-size`），所以用 `generateblock` 代替"直接交给矿工"。F4 被交易池拒，是因为它在验证签名之前就被判为非标准，所以这一条的结论以共识库的结果为准。

## 6. 安全性对比

| 攻击者 | 普通 P2WPKH | SegWit + 设备签名 | Legacy + 设备签名 |
|---|---|---|---|
| 只有量子计算机，出金前 | 公钥没公开就安全 | 安全：链上只有脚本哈希 | 设备公钥从入金起就公开，量子计算机可以提前算出设备私钥，但单靠它取不走钱 |
| 只有量子计算机，出金窗口内 | 可被抢先转走 | 安全，靠 PQSB 的界 | 安全，靠 PQSB 的界 |
| 只有电脑被入侵 | 会被盗（没有硬件钱包时） | **安全** | **安全** |
| 量子计算机 + 电脑被入侵 | 会被盗 | 会被盗，但两者必须在出金那几分钟内同时满足 | 会被盗；量子计算机随时可以先做准备，只需在出金导出秘密时入侵电脑 |
| secp256k1 被经典方法攻破（声称的，未证实；见下面的说明），电脑没被入侵 | 公钥一公开就会被盗 | 安全，靠 PQSB 的界 | 安全，靠 PQSB 的界；联签不起作用 |
| secp256k1 被经典方法攻破 + 电脑被入侵 | 会被盗 | 秘密为一次出金离开设备起就会被盗：电脑可以自己伪造设备签名 | 同左 |

补充说明：
- **secp256k1 被削弱：** 2026-12-07，Bitcoin Core 的开发者针对一个声称的、尚未证实的 secp256k1 突破提出了密码学升级（[公告](https://x.com/fanquake/status/2130074012592099826)、[设计](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338)），没有说是经典攻击还是量子攻击。设备挡被入侵电脑靠的是普通的 secp256k1 签名，这层保护会失效；PQSB 的界不会，因为 PQSB 不假设椭圆曲线离散对数难解（`docs/security.md`）。上表最后两行写了还剩什么。升级里基于哈希的签名（SHRINCS）才是长久之计，PQSB 是现有规则下的过渡方案。
- **Grover 算法：** 量子计算机理论上能把伪造搜索平方加速，比如把 2^80 降到约 2^40 次迭代。但这些迭代只能一次接一次地做，要在约 10 分钟的窗口里完成，远超可预见的量子硬件。仓库文档对这一点"没有量化"，这里是估算，不是证明。
- **密钥不能重用：** 每把锁的设备密钥只用一次。如果把它用在别处，或者改用 BIP32 非强化派生又泄露了 xpub，SegWit 版"出金前公钥不上链"的优势就没了。
- **能否把 Legacy 的公钥藏起来：** 改成 P2PKH 写法要多 3 个操作。等级 124 会变成 202 个，超过上限；等级 140 正好 201 个，但需要重算 `OP_DEPTH` 和各处的栈深度，没有实测。收益只是收紧上表最后一行的时间窗口，不建议这样做。

## 7. 局限与下一步

- **设备是模拟的。** 真设备需要定制固件：
  - SegWit：对 OP_CODESEPARATOR 之后那段脚本计算 BIP143 sighash，Ledger 和 Trezor 现有的比特币 App 都做不到；
  - Legacy：计算传统 sighash（包括 FindAndDelete 的规则），并接收约 1 万字节的脚本。
  
  比较容易起步的是开源设备，比如 SeedSigner、Krux 或 Jade 的分支。
- **设备界面：** 要显示锁的指纹、收款地址、金额、找零地址和手续费，原型里用"用户已同意"的参数代替。
- **派生方法：** HMAC 流是为原型临时写的，没有经过审计，也没有和 BIP32 或 BIP85 对齐。
- **交易格式：** 没有类似 PSBT 的交换格式，电脑和设备之间直接传 Python 对象。
- **秘密导出后的保护：** 导出后，秘密以明文出现在电脑内存里，而且比出金时公开的要多：一笔出金只公开这把锁 8 或 9 个标量的开口，导出的秘密能推出全部 79 或 88 个。从导出那一刻起，这把锁就只剩设备的普通签名保护，不管这笔出金有没有上链。所以每把锁只能用一次：不要再往它充值，上面剩下的币要尽快花掉。没有设备签名仍然转不走钱。量子计算机加电脑被入侵的组合依然成立，见第 6 节。

## 8. 移植到 SeedSigner

SegWit 版的设备端已经改写成 SeedSigner 的代码，放在与 PQSB 克隆同级的 SeedSigner 克隆里（从 PQSB 根目录看是 `../seedsigner`，基于上游提交 5f7bffd），说明见其中的 `docs/pqsb.md`。

* **不保存状态：** 每个请求都从"种子 + 网络 + 等级 + 锁编号"重建锁，所以原型里的"登记脚本"不再需要。
* **派生（第 3 版）：** 直接从 BIP39 种子做 HMAC，中间不经过任何 BIP32 密钥：先由种子得到根，再由根和（网络、等级、锁编号）得到每把锁的值，最后用 HMAC 分成互相独立的两支：标量种子（确认出金后交给电脑）和签名密钥种子（永不离开设备）。第 2 版的根取自一条 BIP32 强化路径；拿到钱包根扩展公钥的量子攻击者能派生出它的所有子密钥，强化的也不例外，所以弃用。同一组助记词在第 3 版和第 2 版下得到的锁不同。规则和对照值见 SeedSigner 的 `docs/pqsb.md` 和 Jade 分支的 `docs/pqsb.md`。实验性，未经评审。
* **数据交换：** 电脑和设备之间的消息放在 UR `bytes` 动态二维码里，电脑发出的请求是 JSON（`pqsb: 2`）；设备返回的三种响应都是 124 到 169 个字符的文本，各用**一张静态二维码**，其中 secrets 只含 32 字节的标量种子和锁的参数。请求有三种：`lock-request`、`spend-request`、`sign-request`；对应的响应是 `lock`、`secrets`、`signature`。
* **界面流程：** 在主菜单扫码 → 选种子 → 逐个确认输出 → 确认金额和手续费（超过 10% 会警告）→"Secrets will leave"或"Sign"→ 显示二维码。
* **秘密不进日志：** 秘密在显示二维码的 View 内部才计算，不作为 View 参数传递，因为 SeedSigner 会把 View 参数写进日志。有一个测试专门检查 DEBUG 日志里没有秘密。

![SeedSigner 上的 PQSB 界面](img/seedsigner_pqsb_screens.png)

**测试：** SeedSigner 的测试套件共 453 个，全部通过：原有 411 个，新增 42 个。新增测试包括：
* 派生与第 3 版规范的 6 组对照值逐字节一致；
* 与 `qsb2` 逐字节对比脚本、地址、OP_CODESEPARATOR 位置、sighash 和签名；
* 对错误请求的拒绝；
* 各个界面流程，包括在警告界面返回时不会导出任何秘密。

**端到端：** 电脑端是 `seedsigner_host.py`。每条消息都经过 SeedSigner 自己的二维码编码器和 `DecodeQR`，只省略了摄像头、屏幕和按键。在 `implementation-app` 目录下运行：

```sh
BITCOIN_BIN=/opt/homebrew/bin DYLD_LIBRARY_PATH=/opt/homebrew/lib PYTHONPATH=../../../seedsigner/src \
    ../../../seedsigner/.venv/bin/python experiments/seedsigner_host.py --level 80
```

| 情形 | 测试参数 | 64 | 80 |
|---|---|---|---|
| D. 正常出金，SeedSigner 签名 | 共识库通过、交易池接受、已挖出 | 同左 | 同左 |
| A. 电脑自己签最后那个检查 | 共识库拒绝 | 同左 | 同左 |
| B. 电脑搜出一笔转给自己的交易，并发出签名请求 | 设备屏幕显示攻击者的地址，用户拒绝 | 同左 | 同左 |
| C. 把设备的签名挪到这笔转给自己的交易上 | 共识库拒绝 | 同左 | 同左 |
| 用时（第 3 版派生） | 秒级 | 1 秒（65,536 次尝试） | 41 秒（8.1 亿次尝试） |

SeedSigner 默认的中密度下，各消息需要的二维码帧数：

| 消息 | 大小 | 帧数 |
|---|---|---|
| lock-request（电脑屏幕） | 86 字节 | 3 |
| **lock**（静态文本） | **124 字符** | **1**（原来 9 帧） |
| spend-request（电脑屏幕） | 250 字节 | 9 |
| **secrets**（标量种子，静态文本） | **129 字符** | **1**（原来 79 个标量用 JSON 传时是 87 帧） |
| sign-request（电脑屏幕） | 304 字节 | 11 |
| **signature**（静态文本） | **169 字符** | **1**（原来 9 帧） |

尚未完成：

* 还没在真设备上运行。
* 设备返回的响应都只要一帧。电脑发出的请求仍是 3 到 11 帧的动态码，但显示在电脑的大屏幕上。
* 设备不保存状态，所以签名界面是唯一的防线：用户必须在这一步核对收款地址。
* Legacy 版还没有移植。

## 9. 移植到 Jade

SegWit 版的设备端也做成了 Jade 固件，放在与 PQSB 克隆同级的 Jade 克隆里（从 PQSB 根目录看是 `../jade`，本地分支 `pqsb`，基于上游提交 661fa0f；d16e44d 时共 15 个提交，之后还有一个只改文档的提交），说明见其中的 `docs/pqsb.md`。它只在 Jade 的 QEMU 模拟器和 libjade（Jade 编译成的 Linux 库）里跑过，没有在真设备上运行。主网和 Liquid 一律拒绝。下面用到的 `jade_host.py` 和 `jade_vectors.py` 就在本目录里。

* **派生（第 3 版）：** 和 SeedSigner 的第 3 版相同：直接从 BIP39 种子做 HMAC，中间不经过任何 BIP32 密钥（规则和原因见第 8 节）。第 2 版的根取自一条 BIP32 强化路径；拿到钱包根扩展公钥的量子攻击者能派生出它的所有子密钥，强化的也不例外，而 Jade 允许电脑读取这个根扩展公钥，所以弃用。同一组助记词在第 3 版和第 2 版下得到的锁不同，本固件只派生第 3 版的锁。
* **与 SeedSigner 一致：** 同一组助记词（和口令）、网络、等级、锁编号，在 Jade 和 SeedSigner 上得到同一个锁，就 8 组固定向量所见如此。向量是对照 SeedSigner 提交 dde14b1（github.com/jianmliu/seedsigner 的 `pqsb-device` 分支，干净的检出）生成的。`jade_vectors.py` 先复现书面规范中的 6 个对照值，再按规范自己算出四个值（根、锁值、标量种子、密钥种子）；8 组向量里，SeedSigner 的 `lock_roots` 和 `lock_seeds` 给出的四个值全部与之相同。标量、密钥、脚本、地址和摘要取自 SeedSigner 的函数，并与 `qsb2` 核对。固件自检核对的是同一组向量。
* **拒绝的钱包：** 设备内存里没有 64 字节 BIP39 种子的钱包，每条 PQSB 消息都被拒绝（`INTERNAL_ERROR`，"PQSB needs the wallet's BIP39 seed: restore the wallet from its recovery phrase"）。这包括：0.1.33 之前的固件设置的、没有口令的钱包（Jade 当时只存了主密钥），以及仅在调试版里，用 32 字节 `seed` 调用 `debug_set_mnemonic` 设置的钱包和 `debug_handshake` 存下的钱包。其他加载钱包的方式都有种子。详见 Jade 的 `docs/pqsb.md`。
* **数据交换：** 电脑和设备之间走 Jade 自己的 USB 消息（CBOR），不用二维码：`pqsb_get_lock` 返回地址、公钥、指纹和完整脚本；`pqsb_get_secrets` 返回 32 字节的标量种子；`pqsb_sign` 返回 DER 加 SIGHASH_ALL。
* **界面流程：** 逐个显示输出（完整地址）→ "Spend From"（锁的等级、编号和指纹）→ 金额和手续费（超过 10% 会警告）→ 取秘密时再显示"Secrets for this lock will leave the device"。

**秘密，以及为什么每个锁只能用一次。** 搜索要用到全部标量，所以用户确认一笔花费后，设备交出这个锁的标量种子，由它能算出全部 79 个（或 88 个）标量。一笔花费公开的要少得多：每个位置一个开口（9 个，等级 87 和 95 是 8 个），再加 4 个（或 6 个）被钉住位置的标签（开口的 SHA-256），而等级的界限正是对只拿到这些的伪造者算的。所以从种子离开设备的那一刻起，不管这笔花费有没有上链，这个锁就只剩普通的 ECDSA 密钥保护，同一地址上的每个币也一样。这样的锁不要再充值，锁上剩下的币要尽快花掉，每个锁只用一次。种子不加密，是因为接收它的就是电脑本身，电脑要用明文去搜索。`localtest` 的锁和同等级、同编号的 `testnet` 锁是同一个锁（只有地址前缀不同），交出一个就等于交出另一个。

**准备环境：** Jade 的构建镜像只有 amd64 版，在 Apple 芯片上镜像里的一切都靠模拟运行（QEMU 从头构建在这台机器上用了 4 到 9 分钟）。完整命令见 Jade 的 `docs/pqsb.md` 的 "Commands" 一节；简要如下，在 Jade 目录下运行：

```sh
IMG=blockstream/jade_builder@sha256:cbf0aabee7513dc8cad8f1d69a5e00f5b73bcd0965a44254627c0de4bfc8c4f2  # Dockerfile.qemu
# 本机的 Python：Jade 固定版本的包，去掉哈希，再加 pytest（不要装 pytest-timeout）
python3 -m venv .venv-pqsb
grep -hoE '^[A-Za-z0-9_.-]+==[^ ]+' requirements.txt pinserver/requirements.txt > /tmp/req-nohash.txt
.venv-pqsb/bin/pip install -r /tmp/req-nohash.txt pytest
# 镜像里的 Python，给 libjade（情形 B）用
docker run --rm --platform linux/amd64 -v $PWD:/jade $IMG /bin/bash -c "cd /jade && \
  grep -hoE '^[A-Za-z0-9_.-]+==[^ ]+' requirements.txt pinserver/requirements.txt > /tmp/req.txt && \
  pip install --target /jade/.pylibs-linux -r /tmp/req.txt pytest"
# QEMU：--ci 构建，确认界面 100 毫秒后自动确认；然后启动（每次启动都是一台新设备）
docker run --rm --platform linux/amd64 -v $PWD:/jade $IMG /bin/bash -c "cd /jade && \
  pushd /opt/esp/idf && . ./export.sh && popd && ./tools/switch_to.sh qemu --dev --ci --psram && \
  idf.py build && ./tools/fwprep.py build/jade.bin build"
docker run -d --rm --name jade_qemu --platform linux/amd64 -v $PWD:/jade \
  -p 127.0.0.1:30121:30121/tcp -p 127.0.0.1:30122:30122/tcp $IMG /bin/bash -c \
  "cd /jade && ./main/qemu/make_flash_img.sh && ./main/qemu/qemu_run.sh && sleep infinity"
# ……运行……
docker stop jade_qemu
```

**运行 `jade_host.py`：** 需要 `bitcoind`（`BITCOIN_BIN` 是它所在的目录）、上面的 Jade 环境，并把 Jade 目录放进 `PYTHONPATH`（用其中的 `jadepy`）。脚本加载的参考代码要用 `embit`；环境里没有时，脚本从 SeedSigner 的环境里读（从 PQSB 根目录看是 `../seedsigner/.venv`，或由 `$SEEDSIGNER_SITE` 指定）。在 `implementation-app` 目录下：

```sh
J=../../../jade
BITCOIN_BIN=/opt/homebrew/bin PYTHONPATH=$J $J/.venv-pqsb/bin/python experiments/jade_host.py \
    --jade tcp:localhost:30121 --level 64          # 或 --test
```

* 脚本会启动一个用完即删的 regtest 节点，用 `debug_set_mnemonic` 把设备里的钱包换成测试助记词（所以需要调试版固件），然后在设备上建锁、核对、充值、取秘密、搜索、取签名、挖出。
* 因为它会替换设备里的钱包，`--jade` 不是 `tcp:` 开头的模拟器地址时，脚本拒绝运行，除非加上 `--i-know-this-wipes-the-device-wallet`。
* 情形 B 单独运行，只涉及设备，对象是用 `--no-ci` 构建的 libjade（界面等待按键），在构建镜像里执行。在 Jade 目录下：

```sh
E=/path/to/PQSB/pqai-btc-everything/implementation-app/experiments
docker run --rm --platform linux/amd64 -v $PWD:/jade $IMG /bin/bash -c 'cd /jade && ./libjade/make_libjade.sh Debug --no-ci'
docker run --rm --platform linux/amd64 -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=/jade/.pylibs-linux:/jade \
  -e LD_LIBRARY_PATH=/jade/build_linux/libjade -v $PWD:/jade -v $E:/exp:ro $IMG /bin/bash -c \
  'cd /jade && python /exp/jade_host.py --case-b-libjade --level 64'      # 也可以 --level 64 --test
docker run --rm --platform linux/amd64 -v $PWD:/jade $IMG /bin/bash -c 'cd /jade && ./libjade/make_libjade.sh Debug'
```

**结果**（2026-12-07；固件是 QEMU 的 `--ci` 构建，版本字符串 `1.0.42-16-gd16e44db`，由 d16e44d 构建，派生为第 3 版；跑在本机的 Docker 里，搜索用本机 GPU）。

| 情形 | 测试参数 | 64 |
|---|---|---|
| 正常出金，Jade 签名 | 已挖出 | 已挖出 |
| A. 电脑自己签最后那个检查 | 被拒绝 | 被拒绝 |
| B. 电脑让 Jade 转给攻击者（libjade `--no-ci`） | Jade 屏幕显示攻击者的地址，用户拒绝；没有签名，也没有秘密 | 同左 |
| C. 把 Jade 的签名挪到转给攻击者的交易上 | 被拒绝 | 被拒绝 |
| 搜索（正常出金；转走交易） | 4,096 次、0.1 秒；4,096 次、0.1 秒 | 65,536 次、0.1 秒；458,752 次、0.3 秒 |
| 挖出的交易（vsize 1,061） | `d347da75…a196a` | `8555c9a9…1cc4` |

完整 txid：`d347da752f6c01f2d4be6cb9f644a38e6eeaf2521be40d0fcf5efd57a89a196a`（测试参数）和 `8555c9a98f4cad88e7696062aa194ee7263abf591ecdc0162c3e409c4c591cc4`（等级 64）。每次运行都用一条新的 regtest 链，这些 txid 只存在于当次运行中。等级 64 下的锁就是固定向量 0 的锁（指纹 9286658b）。情形 B 在 libjade `--no-ci`（屏幕 320 x 170）上跑了等级 64 和等级 64 加 `--test`，都通过。同一固件上，`test_pqsb.py` 的 11 个测试在 QEMU 和 libjade 上全部通过，Jade 自己的 pytest 套件也通过（QEMU：259 个通过、16 个跳过；libjade：275 个通过）。

**等级 80 没有用第 3 版重跑。** 它唯一一次完整的出金（正常搜索 42.8 秒、28.7 亿次尝试；txid `d6e4b3fbdc2b749781ead3b64cf14e311ba52e74ccc7c109c17816e929426adf`）是在较早的固件构建上、按第 2 版派生跑的，对第 3 版不说明任何问题，也不是本固件的结果。等级 72、87、88、95 从没有端到端跑过；87 和 95 由固定向量和自检覆盖，72 和 88 只有自检的大小和结构检查。

局限（简要）：Jade 只在 QEMU 和 libjade 里跑过，没有上过真设备；拒绝主网；派生（第 3 版）和消息格式都是这个原型自定义的，没有经过审计；没有 BIP39 种子的钱包会被拒绝，第 2 版的锁不再支持；秘密交出后每个锁只能用一次；签名这一步只能靠用户在屏幕上核对，而屏幕不显示 outpoint、version、locktime 和 sequence。完整列表见 Jade 的 `docs/pqsb.md`。
