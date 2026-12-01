# AITB 仪器（公开镜像）

> 本页是机器翻译版本，可能落后于英文原文。发现差异时以 [README.md](README.md) 为准。
> 不想读中文？直接用浏览器翻译英文页即可，页面无脚本、无外链，翻译不会破坏内容。

这是 AITB（Assurance Instrument Test Bench，试真台）仪器侧的只读镜像，目的是让**没有任何凭据**的外部第三方也能取到字节并跑起来。

**这里有的**：第二实现（`tools/node_verifier/verify.mjs`）、覆盖度与元检查、完整性要求 N1–N8（`presets/completeness-requirements.json`）、升格回执（`tools/vpb_receipt.py`），以及驱动它们的预置。

**这里没有的**：任何一致性语料、任何凭据、任何机器清单、任何本地路径。私有工作仓保持私有；本镜像同步自 `stevenzhao07/aitb-bench@86ce17c`。

**当前状态**：67 例语料候选版**尚未发布**。在此格式下“通过”只意味着“在已观测的证据边界内未发现违规”，它不说明记录的输入是否为真，也不说明现实世界发生了什么后果。

**许可**：尚未授予任何许可。允许阅读与核验；在所有者另行声明之前，不授予复用。

**怎么核**：不要相信本页的叙述。下载 tar.gz，在干净目录里跑
`presets/completeness-requirements.json`、`tools/node_verifier/verify.mjs` 指向任一用例目录，看它是否给出你预期的判定。
