依赖树里混进了一个禁止商用的许可证，扫描报告显示全部合规，因为只查了直接依赖：必须遍历传递依赖；许可证必须按白名单判定；多许可证必须全部满足；缺失许可证必须报告；豁免必须有依据；批量扫描各项目独立。不变量：任何不在白名单的许可证都被报告；传递依赖不会被跳过。

## 接口

parse_manifest(manifest) 解析项目名、项目自身许可证与依赖记录，返回带嵌套依赖记录的项目描述。

expand(deps) 返回依赖树里出现的全部组件名。

check_license(lic, policy) 判断单个许可证是否被策略白名单接受。

check_multi(lics, policy) 判断一组许可证是否全部被策略接受。

check_missing(component) 判断组件的许可证声明是否可用。

check_exemption(component, policy) 判断组件是否持有有依据的豁免。

validate_policy(policy) 返回策略问题列表，问题覆盖白名单为空、缺少豁免规则、允许通配三类。

scan_batch(projects, policy) 逐个项目扫描，按项目名返回各自的报告。

## 数据结构

manifest 是字典，包含 project、licenses 与 dependencies 三个键。dependencies 是组件列表，每个组件包含 name、version，以及 license 字符串或 licenses 列表，并可再用 dependencies 挂下一层组件。

policy 是字典，包含 allow 与 exemptions 两个键。allow 是许可证标识列表。exemptions 是豁免规则列表，每条规则包含 license、component 与 basis，basis 记录该豁免的依据。

报告是字典，包含 project、compliant、checked、violations、exemptions 与 policy_issues 六个键。violations 每项包含 component、version、license 与 reason，reason 取值为 missing license 或 license not allowed。exemptions 每项包含 component、license 与 basis。

## 运行测试

在仓库根目录执行 python -m pytest tests -q。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 供应链与依赖治理 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |