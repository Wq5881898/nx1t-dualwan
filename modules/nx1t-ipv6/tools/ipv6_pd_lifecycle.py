"""Pure lease-to-RA policy. This module performs no device writes."""
from dataclasses import dataclass
from ipaddress import IPv6Address, IPv6Network


@dataclass(frozen=True)
class Delegation:
    prefix: IPv6Network
    gateway: IPv6Address
    preferred_until: int
    valid_until: int
    router_until: int

    @property
    def lan(self):
        return IPv6Network((int(self.prefix.network_address) + (0xfd << 64), 64))

    def lifetimes(self, now):
        valid = max(0, min(26, self.valid_until - now))
        preferred = max(0, min(14, valid, self.preferred_until - now))
        default = max(0, min(12, preferred, self.router_until - now))
        return default, preferred, valid


def observation(uid, prefixes, routes, now):
    """Accept one unambiguous usable /56 and one live default next hop."""
    if uid != "nbif1":
        raise ValueError("Unexpected WAN")
    delegated = []
    for entry in prefixes.split():
        network, preferred, valid, *_ = entry.split(",")
        prefix = IPv6Network(network)
        preferred, valid = int(preferred), int(valid)
        if prefix.prefixlen != 56 or not prefix.is_global or not 0 <= preferred <= valid:
            raise ValueError("Invalid delegated prefix")
        if preferred and valid:
            delegated.append((prefix, preferred, valid))
    gateways = []
    for entry in routes.split():
        network, via, lifetime, *_ = entry.split(",")
        if network == "::/0" and int(lifetime) > 0:
            gateway = IPv6Address(via)
            if not gateway.is_link_local:
                raise ValueError("Unexpected default next hop")
            gateways.append((gateway, int(lifetime)))
    if len(delegated) != 1 or len(gateways) != 1:
        return None
    prefix, preferred, valid = delegated[0]
    gateway, remaining = gateways[0]
    return Delegation(prefix, gateway, now+preferred, now+valid, now+remaining)


def transition(active, observed, now):
    """Order operations so an advertised prefix always has ingress protection."""
    if observed is not None and not all(observed.lifetimes(now)):
        observed = None
    if observed is None:
        return ("withdraw_ra", "remove_owned_routes", "remove_owned_filters") if active else ()
    if active is None:
        return ("install_filters", "install_routes", "verify", "advertise")
    if active.prefix == observed.prefix and active.gateway == observed.gateway:
        return ("refresh_lifetimes",)
    if active.prefix == observed.prefix:
        return ("withdraw_ra", "replace_owned_gateway", "verify", "advertise")
    return ("install_new_filters", "install_new_routes", "verify",
            "deprecate_old_and_advertise_new", "remove_old_routes", "remove_old_filters")
