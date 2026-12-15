//! Go 版 `internal/dnsprovider` 的静态描述数据。
//!
//! 这里不接入服务商注册表，只保留 `dnsprovider.List()` 所需的 Meta/Field 信息。
//! `supportsAcme` 与 `supportsDelete` 按 Go 的同名判定函数叠加到注册信息上后再输出。

use serde::Serialize;

/// Go `dnsprovider.Field` 的输出结构，空字段按 `omitempty` 省略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ProviderField {
    pub key: &'static str,
    pub label: &'static str,
    #[serde(skip_serializing_if = "is_empty_str")]
    pub placeholder: &'static str,
    #[serde(skip_serializing_if = "is_false")]
    pub multiline: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub required: bool,
}

/// Go `dnsprovider.Meta` 的输出结构，字段顺序及 `omitempty` 与 Go 一致。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderMeta {
    pub name: &'static str,
    pub title: &'static str,
    #[serde(skip_serializing_if = "is_empty_str")]
    pub id_label: &'static str,
    #[serde(skip_serializing_if = "is_empty_str")]
    pub secret_label: &'static str,
    #[serde(skip_serializing_if = "is_empty_fields")]
    pub extra: &'static [ProviderField],
    #[serde(skip_serializing_if = "is_false")]
    pub supports_line: bool,
    #[serde(skip_serializing_if = "is_empty_str")]
    pub doc_url: &'static str,
    #[serde(skip_serializing_if = "is_false")]
    pub supports_acme: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub supports_remark: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub supports_delete: bool,
}

pub const DEFAULT_IPV4_URLS: &[&str] = &[
    "https://ipv4.ddnspod.com",
    "https://api.ipify.org",
    "https://ipv4.icanhazip.com",
    "https://myip.ipip.net",
];

pub const DEFAULT_IPV6_URLS: &[&str] = &[
    "https://ipv6.ddnspod.com",
    "https://api6.ipify.org",
    "https://ipv6.icanhazip.com",
    "https://v6.ident.me",
];

/// 36 个服务商的注册信息；布尔能力位在此保留 Go 文件内的原值，
/// `list()` 会再叠加 Go `SupportsTXT` / `SupportsDelete` 的硬编码名单。
const PROVIDER_METAS: &[ProviderMeta] = &[
    ProviderMeta {
        name: "alidns",
        title: "阿里云 DNS",
        id_label: "AccessKey ID",
        secret_label: "AccessKey Secret",
        extra: &[],
        supports_line: true,
        doc_url: "https://ram.console.aliyun.com/manage/ak",
        supports_acme: false,
        supports_remark: true,
        supports_delete: false,
    },
    ProviderMeta {
        name: "aliesa",
        title: "阿里云 ESA（边缘安全加速）",
        id_label: "AccessKey ID",
        secret_label: "AccessKey Secret",
        extra: &[ProviderField {
            key: "endpoint",
            label: "接口地址",
            placeholder: "默认 https://esa.cn-hangzhou.aliyuncs.com；国际站为 https://esa.ap-southeast-1.aliyuncs.com",
            multiline: false,
            required: false,
        }],
        supports_line: false,
        doc_url: "https://ram.console.aliyun.com/manage/ak",
        supports_acme: true,
        supports_remark: false,
        supports_delete: true,
    },
    ProviderMeta {
        name: "baiducloud",
        title: "百度智能云 DNS",
        id_label: "AccessKey ID",
        secret_label: "SecretAccessKey",
        extra: &[],
        supports_line: false,
        doc_url: "https://console.bce.baidu.com/iam/#/iam/accesslist",
        supports_acme: true,
        supports_remark: false,
        supports_delete: true,
    },
    ProviderMeta {
        name: "bunny",
        title: "Bunny DNS",
        id_label: "",
        secret_label: "Account API Key",
        extra: &[],
        supports_line: false,
        doc_url: "https://dash.bunny.net/account/settings",
        supports_acme: true,
        supports_remark: false,
        supports_delete: false,
    },
    ProviderMeta {
        name: "callback",
        title: "自定义回调",
        id_label: "",
        secret_label: "",
        extra: &[
            ProviderField {
                key: "url",
                label: "回调地址",
                placeholder: "https://example.com/ddns?domain={domain}&ip={ip}",
                multiline: false,
                required: true,
            },
            ProviderField {
                key: "method",
                label: "请求方法",
                placeholder: "GET",
                multiline: false,
                required: false,
            },
            ProviderField {
                key: "headers",
                label: "请求头",
                placeholder: "每行一个，格式 Key: Value",
                multiline: true,
                required: false,
            },
            ProviderField {
                key: "body",
                label: "请求体",
                placeholder: "可用变量 {ip} {domain} {subDomain} {zone} {recordType} {ttl} {timestamp}",
                multiline: true,
                required: false,
            },
            ProviderField {
                key: "successContent",
                label: "成功标识",
                placeholder: "每行一个，响应包含任意一项即成功；留空只检查状态码",
                multiline: true,
                required: false,
            },
        ],
        supports_line: false,
        doc_url: "",
        supports_acme: false,
        supports_remark: false,
        supports_delete: false,
    },
    ProviderMeta {
        name: "cloudflare",
        title: "Cloudflare",
        id_label: "账号邮箱",
        secret_label: "API Token / Global API Key",
        extra: &[ProviderField {
            key: "proxied",
            label: "代理状态",
            placeholder: "true 或 false；留空不管理已有记录的代理状态，新建记录默认 false",
            multiline: false,
            required: false,
        }],
        supports_line: false,
        doc_url: "https://dash.cloudflare.com/profile/api-tokens",
        supports_acme: false,
        supports_remark: true,
        supports_delete: false,
    },
    ProviderMeta {
        name: "cloudns",
        title: "ClouDNS",
        id_label: "Auth ID / Sub Auth ID / Sub Auth User",
        secret_label: "Auth Password",
        extra: &[ProviderField {
            key: "authType",
            label: "认证类型",
            placeholder: "auth-id（默认）、sub-auth-id 或 sub-auth-user，与上面的 ID 对应",
            multiline: false,
            required: false,
        }],
        supports_line: false,
        doc_url: "https://www.cloudns.net/wiki/article/42/",
        supports_acme: true,
        supports_remark: false,
        supports_delete: true,
    },
    ProviderMeta {
        name: "desec",
        title: "deSEC",
        id_label: "",
        secret_label: "API Token",
        extra: &[],
        supports_line: false,
        doc_url: "https://desec.readthedocs.io/en/latest/auth/tokens.html",
        supports_acme: true,
        supports_remark: false,
        supports_delete: true,
    },
    ProviderMeta {
        name: "dnsla",
        title: "DNS.LA",
        id_label: "APIID",
        secret_label: "APISecret",
        extra: &[],
        supports_line: false,
        doc_url: "https://www.dns.la/docs/ApiDoc",
        supports_acme: true,
        supports_remark: false,
        supports_delete: true,
    },
    ProviderMeta {
        name: "dnspod",
        title: "DNSPod (国内站 Token)",
        id_label: "ID",
        secret_label: "Token",
        extra: &[],
        supports_line: true,
        doc_url: "https://console.dnspod.cn/account/token/token",
        supports_acme: false,
        supports_remark: true,
        supports_delete: false,
    },
    ProviderMeta {
        name: "dnspodcom",
        title: "DNSPod (国际站 Token)",
        id_label: "ID",
        secret_label: "Token",
        extra: &[],
        supports_line: false,
        doc_url: "https://www.dnspod.com/",
        supports_acme: false,
        supports_remark: true,
        supports_delete: false,
    },
    ProviderMeta {
        name: "duckdns",
        title: "DuckDNS",
        id_label: "",
        secret_label: "Token",
        extra: &[],
        supports_line: false,
        doc_url: "https://www.duckdns.org/",
        supports_acme: false,
        supports_remark: false,
        supports_delete: false,
    },
    ProviderMeta {
        name: "dynadot",
        title: "Dynadot",
        id_label: "",
        secret_label: "Dynamic DNS 密码",
        extra: &[],
        supports_line: false,
        doc_url: "https://www.dynadot.com/help/question/enable-DDNS",
        supports_acme: false,
        supports_remark: false,
        supports_delete: false,
    },
    ProviderMeta {
        name: "dyndns2",
        title: "DynDNS2 (No-IP / Dynu / DynDNS …)",
        id_label: "用户名",
        secret_label: "密码",
        extra: &[ProviderField {
            key: "server",
            label: "更新地址",
            placeholder: "默认 https://dynupdate.no-ip.com/nic/update；Dynu 为 https://api.dynu.com/nic/update",
            multiline: false,
            required: false,
        }],
        supports_line: false,
        doc_url: "https://www.noip.com/integrate/request",
        supports_acme: false,
        supports_remark: false,
        supports_delete: false,
    },
    ProviderMeta {
        name: "dynv6",
        title: "dynv6",
        id_label: "",
        secret_label: "HTTP Token",
        extra: &[],
        supports_line: false,
        doc_url: "https://dynv6.com/keys",
        supports_acme: false,
        supports_remark: false,
        supports_delete: false,
    },
    ProviderMeta {
        name: "edgeone",
        title: "腾讯云 EdgeOne",
        id_label: "SecretId",
        secret_label: "SecretKey",
        extra: &[ProviderField {
            key: "endpoint",
            label: "接口地址",
            placeholder: "默认 https://teo.tencentcloudapi.com；国际站为 https://teo.intl.tencentcloudapi.com",
            multiline: false,
            required: false,
        }],
        supports_line: true,
        doc_url: "https://console.cloud.tencent.com/cam/capi",
        supports_acme: true,
        supports_remark: false,
        supports_delete: true,
    },
    ProviderMeta {
        name: "eranet",
        title: "新网互联 (Eranet)",
        id_label: "AccessInstanceID",
        secret_label: "AccessKeySecret",
        extra: &[],
        supports_line: false,
        doc_url: "https://help.eranet.com/domain/resolve/20260407145050/",
        supports_acme: true,
        supports_remark: false,
        supports_delete: true,
    },
    ProviderMeta {
        name: "gandi",
        title: "Gandi",
        id_label: "",
        secret_label: "Personal Access Token",
        extra: &[],
        supports_line: false,
        doc_url: "https://admin.gandi.net/organizations/account/pat",
        supports_acme: true,
        supports_remark: false,
        supports_delete: false,
    },
    ProviderMeta {
        name: "gcore",
        title: "Gcore",
        id_label: "",
        secret_label: "Permanent API Token",
        extra: &[],
        supports_line: false,
        doc_url: "https://accounts.gcore.com/profile/api-tokens",
        supports_acme: true,
        supports_remark: false,
        supports_delete: true,
    },
    ProviderMeta {
        name: "godaddy",
        title: "GoDaddy",
        id_label: "API Key",
        secret_label: "API Secret",
        extra: &[],
        supports_line: false,
        doc_url: "https://developer.godaddy.com/keys",
        supports_acme: false,
        supports_remark: false,
        supports_delete: false,
    },
    ProviderMeta {
        name: "hipmdnsmgr",
        title: "HiPM DNSMgr",
        id_label: "面板地址 (Base URL)",
        secret_label: "API 令牌",
        extra: &[],
        supports_line: false,
        doc_url: "https://github.com/HiPM-Tech/HiDNS",
        supports_acme: true,
        supports_remark: false,
        supports_delete: true,
    },
    ProviderMeta {
        name: "huaweicloud",
        title: "华为云 DNS",
        id_label: "Access Key ID",
        secret_label: "Secret Access Key",
        extra: &[],
        supports_line: false,
        doc_url: "https://console.huaweicloud.com/iam/#/mine/accessKey",
        supports_acme: false,
        supports_remark: true,
        supports_delete: false,
    },
    ProviderMeta {
        name: "namecheap",
        title: "Namecheap",
        id_label: "",
        secret_label: "Dynamic DNS Password",
        extra: &[],
        supports_line: false,
        doc_url: "https://www.namecheap.com/support/knowledgebase/article.aspx/29/11/how-to-dynamically-update-the-hosts-ip-with-an-http-request/",
        supports_acme: false,
        supports_remark: false,
        supports_delete: false,
    },
    ProviderMeta {
        name: "namecom",
        title: "Name.com",
        id_label: "Username",
        secret_label: "API Token",
        extra: &[],
        supports_line: false,
        doc_url: "https://www.name.com/account/settings/api",
        supports_acme: true,
        supports_remark: false,
        supports_delete: true,
    },
    ProviderMeta {
        name: "namesilo",
        title: "NameSilo",
        id_label: "",
        secret_label: "API Key",
        extra: &[],
        supports_line: false,
        doc_url: "https://www.namesilo.com/account/api-manager",
        supports_acme: true,
        supports_remark: false,
        supports_delete: true,
    },
    ProviderMeta {
        name: "nowcn",
        title: "时代互联 (Now.cn)",
        id_label: "AccessInstanceID",
        secret_label: "AccessKeySecret",
        extra: &[],
        supports_line: false,
        doc_url: "https://help.now.cn/domain/resolve/20260310102214/",
        supports_acme: true,
        supports_remark: false,
        supports_delete: true,
    },
    ProviderMeta {
        name: "ns1",
        title: "NS1",
        id_label: "",
        secret_label: "API Key",
        extra: &[],
        supports_line: false,
        doc_url: "https://my.nsone.net/#/account/settings",
        supports_acme: true,
        supports_remark: false,
        supports_delete: false,
    },
    ProviderMeta {
        name: "ovh",
        title: "OVHcloud",
        id_label: "Application Key",
        secret_label: "Application Secret",
        extra: &[
            ProviderField {
                key: "consumerKey",
                label: "Consumer Key",
                placeholder: "",
                multiline: false,
                required: true,
            },
            ProviderField {
                key: "endpoint",
                label: "接入点",
                placeholder: "ovh-eu（默认）、ovh-ca、ovh-us 或完整 API 地址",
                multiline: false,
                required: false,
            },
        ],
        supports_line: false,
        doc_url: "https://api.ovh.com/createToken/",
        supports_acme: true,
        supports_remark: false,
        supports_delete: false,
    },
    ProviderMeta {
        name: "porkbun",
        title: "Porkbun",
        id_label: "API Key",
        secret_label: "Secret API Key",
        extra: &[],
        supports_line: false,
        doc_url: "https://porkbun.com/account/api",
        supports_acme: false,
        supports_remark: false,
        supports_delete: false,
    },
    ProviderMeta {
        name: "rainyun",
        title: "雨云",
        id_label: "",
        secret_label: "API 密钥",
        extra: &[],
        supports_line: true,
        doc_url: "https://app.rainyun.com/account/settings/api-key",
        supports_acme: true,
        supports_remark: false,
        supports_delete: true,
    },
    ProviderMeta {
        name: "route53",
        title: "Amazon Route 53",
        id_label: "Access Key ID",
        secret_label: "Secret Access Key",
        extra: &[ProviderField {
            key: "hostedZoneId",
            label: "托管区域 ID",
            placeholder: "可选，如 Z0123456789ABC；留空按域名自动查找",
            multiline: false,
            required: false,
        }],
        supports_line: false,
        doc_url: "https://console.aws.amazon.com/iam/home#/security_credentials",
        supports_acme: true,
        supports_remark: false,
        supports_delete: false,
    },
    ProviderMeta {
        name: "spaceship",
        title: "Spaceship",
        id_label: "API Key",
        secret_label: "API Secret",
        extra: &[],
        supports_line: false,
        doc_url: "https://www.spaceship.com/application/api-manager/",
        supports_acme: true,
        supports_remark: false,
        supports_delete: true,
    },
    ProviderMeta {
        name: "tencentcloud",
        title: "腾讯云 DNSPod (API 3.0)",
        id_label: "SecretId",
        secret_label: "SecretKey",
        extra: &[],
        supports_line: true,
        doc_url: "https://console.cloud.tencent.com/cam/capi",
        supports_acme: false,
        supports_remark: true,
        supports_delete: false,
    },
    ProviderMeta {
        name: "tnethk",
        title: "Tnet.hk",
        id_label: "AccessInstanceID",
        secret_label: "AccessKeySecret",
        extra: &[],
        supports_line: false,
        doc_url: "https://help.tnet.hk/domain/resolve/20260403163405/",
        supports_acme: true,
        supports_remark: false,
        supports_delete: true,
    },
    ProviderMeta {
        name: "trafficroute",
        title: "火山引擎 DNS",
        id_label: "Access Key ID",
        secret_label: "Secret Access Key",
        extra: &[],
        supports_line: true,
        doc_url: "https://console.volcengine.com/iam/keymanage/",
        supports_acme: true,
        supports_remark: false,
        supports_delete: true,
    },
    ProviderMeta {
        name: "vercel",
        title: "Vercel",
        id_label: "",
        secret_label: "Access Token",
        extra: &[ProviderField {
            key: "teamId",
            label: "团队 ID（可选）",
            placeholder: "域名在团队账号下时填写，形如 team_xxxx",
            multiline: false,
            required: false,
        }],
        supports_line: false,
        doc_url: "https://vercel.com/account/settings/tokens",
        supports_acme: true,
        supports_remark: false,
        supports_delete: true,
    },
];

/// 与 Go `dnsprovider.List()` 等价：叠加能力判定后按名称升序返回。
pub fn list() -> Vec<ProviderMeta> {
    let mut out: Vec<ProviderMeta> = PROVIDER_METAS
        .iter()
        .cloned()
        .map(|mut meta| {
            meta.supports_acme = supports_txt(meta.name) || meta.supports_acme;
            meta.supports_delete = supports_delete(meta.name) || meta.supports_delete;
            meta
        })
        .collect();
    out.sort_by(|left, right| left.name.cmp(right.name));
    out
}

/// Go `dnsprovider/txt.go` 中 `SupportsTXT` 的内置服务商名单。
fn supports_txt(name: &str) -> bool {
    matches!(
        name,
        "alidns"
            | "cloudflare"
            | "tencentcloud"
            | "dnspod"
            | "dnspodcom"
            | "huaweicloud"
            | "godaddy"
            | "porkbun"
            | "dynv6"
    )
}

/// Go `dnsprovider/delete.go` 中 `SupportsDelete` 的内置服务商名单。
pub fn supports_delete(name: &str) -> bool {
    matches!(
        name,
        "alidns"
            | "cloudflare"
            | "tencentcloud"
            | "dnspod"
            | "dnspodcom"
            | "huaweicloud"
            | "godaddy"
            | "porkbun"
            | "dynv6"
            | "route53"
            | "gandi"
            | "ns1"
            | "bunny"
            | "ovh"
    )
}

fn is_empty_str(value: &&str) -> bool {
    value.is_empty()
}

fn is_empty_fields(value: &&[ProviderField]) -> bool {
    value.is_empty()
}

fn is_false(value: &bool) -> bool {
    !*value
}
