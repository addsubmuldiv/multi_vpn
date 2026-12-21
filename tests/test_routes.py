import threading,pytest
from multi_vpn.model import RouteRegistry
from multi_vpn.session import routes_for,parse_targets,target_routes

@pytest.mark.parametrize('hosts_first',[True,False])
def test_explicit_hosts_override_only_broader_routes(hosts_first):
    registry=RouteRegistry()
    hosts=target_routes(['10.0.0.0/8'],parse_targets('10.1.1.2，10.1.1.3\n10.1.1.2'))
    assert hosts==['10.1.1.2/32','10.1.1.3/32']
    entries=[('hosts',hosts,True),('auto',['10.0.0.0/8'],False)]
    for owner,routes,explicit in entries if hosts_first else reversed(entries):
        registry.acquire(owner,routes,host_only=explicit)
    with pytest.raises(RuntimeError):registry.acquire('other',hosts,host_only=True)
    registry.release('hosts')
    with pytest.raises(RuntimeError):registry.acquire('hosts',hosts)

def test_host_selection_respects_exclusions():
    allowed=routes_for({'route_type':1,'expansion_routes':['10.0.0.0/8'],
                        'exclude_routes':['10.2.0.0/16']},'10.1.1.1')
    for ip in ('10.1.1.1','10.2.1.1','192.0.2.1'):
        with pytest.raises(RuntimeError):target_routes(allowed,parse_targets('10.3.1.1,'+ip))
    for text in ('','10.0.0.0/8','::1','10.0.0.1:22'):
        with pytest.raises(ValueError):parse_targets(text)

def test_conflicting_sessions_and_release():
    registry=RouteRegistry();registry.acquire('one',['10.0.0.0/8'])
    with pytest.raises(RuntimeError):registry.acquire('two',['10.1.0.0/16'])
    registry.acquire('two',['192.0.2.0/24']);registry.release('one')
    registry.acquire('three',['10.1.0.0/16'])

def test_gateway_is_excluded_without_changing_default_route():
    routes=routes_for({'route_type':1,'expansion_routes':['192.0.2.0/24']},'192.0.2.10')
    import ipaddress
    assert not any(ipaddress.IPv4Address('192.0.2.10') in ipaddress.IPv4Network(r) for r in routes)
    assert any(ipaddress.IPv4Address('192.0.2.11') in ipaddress.IPv4Network(r) for r in routes)

def test_excluded_networks():
    routes=routes_for({'route_type':1,'expansion_routes':['10.0.0.0/8'],'exclude_routes':['10.2.0.0/16']},'192.0.2.1')
    import ipaddress
    assert not any(ipaddress.IPv4Address('10.2.0.1') in ipaddress.IPv4Network(r) for r in routes)

def test_reject_default_routes():
    with pytest.raises(RuntimeError):routes_for({'route_type':1,'expansion_routes':['0.0.0.0/0']},'192.0.2.1')
