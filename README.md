# ims-mgmt

`ims-mgmt` 是一个 Python 库，供 Linux 宿主集成，用于集中管理普通 LTE Cat 1 数传模组的 IMS。宿主为每块模组维护独立的注册上下文；设备绑定、IMS 承载检查、USIM 鉴权和注册续期使用同一组接口。不同型号的 USB 接口布局和 AT 指令由各自的适配器处理。

分发包名为 `ims-mgmt`，Python 包名为 `ims_mgmt`。目标平台为 ARM Linux，要求 Python 3.10 或更高版本。

## 工作原理

一块模组在 Linux 上通常同时暴露 USB 网卡和 AT 串口。主机通过串口查询模组、访问 USIM，通过网卡与运营商的 IMS 代理（P-CSCF）交换信令。库按以下顺序衔接这两条路径：

1. **绑定设备。** `Binding.verify()` 沿 sysfs 分别查找网卡和串口的 USB 父设备，确认两者指向同一物理模组，再按型号核对 USB 标识和接口号。这样，即使插有两块同型号模组，宿主也能发现串口与网卡配错的情况。
2. **准备 IMS 承载。** `channel.prepare()` 在 AT 事务锁内调用选定的适配器，然后检查该网卡的全局 IPv6 地址。此时确认的是主机具备发送 IMS 信令的本地条件；运营商的注册结果由下一步单独确认。
3. **建立注册上下文。** 宿主提供 IMS 域、P-CSCF 地址、公开身份和 USIM 应用标识，由宿主驱动初始 `REGISTER` 和信令传输。收到 AKA 挑战时，`sim_auth.authenticate()` 通过 AT 逻辑通道把挑战交给 USIM 计算。宿主校验传输、事务及成功响应后，将响应交给 `registration_context()` 提取运营商返回的路由和关联身份。
4. **维持注册。** 宿主为每个已注册设备保存独立的 `RegistrationRefresh` 对象，向其传入发送回调，在事件循环中调用 `tick()`，并将收到的响应交给 `receive()`。续期组件按有效期调度请求，通过事务标识匹配响应；超时、被拒绝或需要重新鉴权时，由宿主决定恢复策略。

内置 Linux 通道使用进程环境选择设备：`IMS_MGMT_MODEM` 指定适配器，`IMS_INTERFACE` 和 `IMS_AT_PORT` 指定网卡与串口，`CAT1_AT_LOCK` 指向该模组的私有锁文件。集中管理多块模组时，宜为每块模组分配独立工作进程和锁路径；访问同一模组的程序则应共用同一把锁。身份及网络参数由宿主从私有配置加载，字段见 [IMSConfig](src/ims_mgmt/protocols/ims_config.py)。

## 开发 Cat 1 适配层

适配器负责回答一个具体问题：**这块模组当前绑定的网卡，是否已接到为 IMS 配置的数据上下文？** 现有实现展示了两种处理方式：

| 适配器 | 判断依据 | 承载处理 |
| --- | --- | --- |
| [NT26](src/ims_mgmt/modems/nt26.py) | 核对 SIM 身份，确认 CID 2 的 APN 为 `ims`，再查询激活状态和 ECM 绑定 | 仅在识别出已知的未激活或未绑定状态时，恢复对应配置 |
| [ML307X](src/ims_mgmt/modems/ml307x.py) | 用 `AT+CGMM` 确认型号，将 `AT+MDIALUP?` 返回的活动 CID 与 `AT+CGDCONT?` 的 APN 对照 | 确认已有 IMS 承载；需要配置时，将原因返回给宿主 |

新增型号时：

1. 在 [binding.py](src/ims_mgmt/modems/binding.py) 为新型号增加匹配规则。先确认目标固件的 VID、PID、AT 接口号和网卡所属 USB 设备；若多个型号共用 USB 标识，再用只读型号查询区分。
2. 在 `src/ims_mgmt/modems/` 新建型号文件，实现 [channel.Adapter](src/ims_mgmt/modems/channel.py) 的 `prepare(self, command, env)`。`command(at_command, timeout)` 返回 AT 响应文本，`env` 提供宿主配置。解析时核对结束状态、上下文编号、APN 和激活标志。成功时返回 `None`；状态未知时抛出带稳定原因的异常。需要恢复配置的型号，应先确认 SIM 和目标上下文，并保证重复调用不会重复写入。
3. 在 `channel.ADAPTERS` 用与绑定规则一致的型号名登记实例。设备配对、串口互斥和本地 IPv6 检查沿用公共实现；注册和续期逻辑留在协议层。
4. 用合成 AT 响应覆盖承载已就绪、APN 不匹配、型号不符、响应截断及重复准备等情况。带硬件验证时，分别记录 USB 配对、承载状态和注册响应，让每项结果都有对应的证据。适配器测试见 [test_core.py](tests/test_core.py)。

许可证：[MIT](LICENSE)。私有配置和问题报告的处理约定见 [SECURITY.md](SECURITY.md)。
