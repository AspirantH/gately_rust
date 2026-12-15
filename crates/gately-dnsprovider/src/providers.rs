//! 各 DNS 服务商实现。每个模块在 `register_all` 中注册工厂。

mod alidns;
mod aliesa;
mod baiducloud;
mod cloudflare;
mod cloudns;
mod desec;
mod dnsla;
mod dnspod;
mod dynadot;
mod edgeone;
mod eranet;
mod gcore;
mod hipmdnsmgr;
mod huaweicloud;
mod more;
mod name_com;
mod namesilo;
mod nowcn;
mod ovh;
mod rainyun;
mod route53;
mod simple;
mod spaceship;
mod tencentcloud;
mod tnethk;
mod trafficroute;
mod vercel;

use crate::ProviderError;

/// 注册 Go `dnsprovider` 中的全部 36 个服务商名称。
pub fn register_all() -> Result<(), ProviderError> {
    alidns::register()?;
    aliesa::register()?;
    baiducloud::register()?;
    cloudflare::register()?;
    cloudns::register()?;
    desec::register()?;
    dnsla::register()?;
    dnspod::register()?;
    dynadot::register()?;
    edgeone::register()?;
    eranet::register()?;
    gcore::register()?;
    hipmdnsmgr::register()?;
    huaweicloud::register()?;
    more::register()?;
    name_com::register()?;
    namesilo::register()?;
    nowcn::register()?;
    ovh::register()?;
    rainyun::register()?;
    route53::register()?;
    simple::register()?;
    spaceship::register()?;
    tencentcloud::register()?;
    tnethk::register()?;
    trafficroute::register()?;
    vercel::register()?;
    Ok(())
}
