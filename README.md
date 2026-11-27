备用验证码打印在纸上之后一直没换过，早就被人拍照留档，出事时反而成了最弱的一环：每一枚备用码只能使用一次，必须带有效期，必须与主因子分开存放，每次使用都要留下审计记录，剩余数量低于下限时必须告警，批量校验时每一枚码各自独立。系统在任何情况下都不允许同一枚备用码被使用两次，也不允许已经过期的码继续有效。

## 策略映射

策略是一个普通映射，字段如下：

- length：备用码长度，取值 8 到 32
- alphabet：可用字符集，至少 16 个互不相同的字符
- ttl_seconds：有效期秒数，必须是正整数
- min_remaining：剩余数量下限，至少为 1
- require_audit：是否要求审计留痕，必须是 True

## 存储形态

存储是普通映射，主因子与备用因子分开放置：

- store 的 primary 键下按账户保存主因子记录
- store 的 backup 键下按账户保存备用因子记录，含 codes 与 audit 两个列表

codes 列表的每一项包含下列键：

- id：码的记录标识
- salt：该码单独的盐
- algorithm：摘要算法名
- digest：加盐摘要的十六进制文本
- issued_at：签发时间戳
- expires_at：过期时间戳
- used_at：使用时间戳，未使用时为 None

audit 列表的每一项包含下列键：

- at：发生时间戳
- account：账户名
- code_id：涉及的码标识，无法定位到具体码时为 None
- outcome：结果，取值为 consumed、rejected:already_used、rejected:expired、rejected:unknown_code

## 返回约定

消费函数返回普通映射，包含四个键：

- ok：是否成功
- reason：结果原因，取值为 ok、unknown_account、unknown_code、already_used、expired
- code_id：成功时的码标识，否则为 None
- remaining：本次调用之后该账户剩余未使用码的数量

批量函数返回普通映射，包含三个键：

- results：按请求先后排列的逐条结果
- ok_count：成功条数
- total：请求总条数

## 判定语义

- 格式判定要求长度与字符集同时符合策略
- 过期判定在 time 等于 expires_at 时即视为过期；缺少 expires_at 时，若 issued_at 与策略中的 ttl_seconds 齐全则按两者之和推导，无法推导视为无效
- 剩余数量按未使用码计数，低于策略下限时判定为需要告警，账户不存在也判定为需要告警
- 策略校验返回问题代码列表，可能出现的代码为 bad_length、bad_alphabet、missing_expiry、missing_min_remaining、missing_audit

## 运行

python -m pytest tests -q

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |

