"""Generated contract predicates; edit formal/contracts.json, then regenerate."""
# BEGIN GENERATED VERIFIED GUARDS
def _contract_argument(value, kind):
    valid = (type(value) is int and value >= 0) if kind == "Nat" else type(value) is bool if kind == "Bool" else type(value) is str if kind == "String" else type(value) is list and all(type(item) is bool for item in value)
    if not valid: raise ValueError("verified guard argument outside its proved domain: " + kind)


def within_budget(budget, used, amount):
    _contract_argument(budget, 'Nat')
    _contract_argument(used, 'Nat')
    _contract_argument(amount, 'Nat')
    return ((used + amount) <= budget)


def before_deadline(now, deadline):
    _contract_argument(now, 'Nat')
    _contract_argument(deadline, 'Nat')
    return (now < deadline)


def fresh_revision(previous, incoming):
    _contract_argument(previous, 'Nat')
    _contract_argument(incoming, 'Nat')
    return (previous < incoming)


def cache_restores(mode):
    _contract_argument(mode, 'String')
    return ((mode == "read-write") or (mode == "read-only"))


def cache_saves(mode):
    _contract_argument(mode, 'String')
    return ((mode == "read-write") or (mode == "write-only"))


def direct_carrier_permitted(anonymous):
    _contract_argument(anonymous, 'Bool')
    return not anonymous


def public_publication_permitted(explicit_public):
    _contract_argument(explicit_public, 'Bool')
    return explicit_public


def detail_permitted(requested, granted):
    _contract_argument(requested, 'Bool')
    _contract_argument(granted, 'Bool')
    return (not requested or granted)


def same_chain_domain(expected, observed):
    _contract_argument(expected, 'String')
    _contract_argument(observed, 'String')
    return (expected == observed)


def different_chain_sources(primary, dna):
    _contract_argument(primary, 'String')
    _contract_argument(dna, 'String')
    return not (primary == dna)


def target_matches(expected, actual):
    _contract_argument(expected, 'String')
    _contract_argument(actual, 'String')
    return (expected == actual)


def package_member_admitted(expected, actual, digest):
    _contract_argument(expected, 'Nat')
    _contract_argument(actual, 'Nat')
    _contract_argument(digest, 'Bool')
    return ((expected == actual) and digest)


def single_content_length(header_count, is_digits):
    _contract_argument(header_count, 'Nat')
    _contract_argument(is_digits, 'Bool')
    return ((header_count == 1) and is_digits)


def trusted_proxy_ip(peer_trusted, has_forwarded):
    _contract_argument(peer_trusted, 'Bool')
    _contract_argument(has_forwarded, 'Bool')
    return (peer_trusted and has_forwarded)


def bounded_json_object(is_object, size, limit):
    _contract_argument(is_object, 'Bool')
    _contract_argument(size, 'Nat')
    _contract_argument(limit, 'Nat')
    return (is_object and (size <= limit))


def typed_envelope_valid(envelope_is_dict, payload_is_dict):
    _contract_argument(envelope_is_dict, 'Bool')
    _contract_argument(payload_is_dict, 'Bool')
    return (envelope_is_dict and payload_is_dict)


def replica_budget_permitted(current_bytes, object_bytes, max_bytes):
    _contract_argument(current_bytes, 'Nat')
    _contract_argument(object_bytes, 'Nat')
    _contract_argument(max_bytes, 'Nat')
    return ((current_bytes + object_bytes) <= max_bytes)


def auth_attempts_permitted(failures, max_failures):
    _contract_argument(failures, 'Nat')
    _contract_argument(max_failures, 'Nat')
    return (failures < max_failures)


def request_envelope_bounded(uri_len, max_uri, header_count, max_headers):
    _contract_argument(uri_len, 'Nat')
    _contract_argument(max_uri, 'Nat')
    _contract_argument(header_count, 'Nat')
    _contract_argument(max_headers, 'Nat')
    return ((uri_len <= max_uri) and (header_count <= max_headers))


def snapshot_pinned(expected, claimed, computed):
    _contract_argument(expected, 'String')
    _contract_argument(claimed, 'String')
    _contract_argument(computed, 'String')
    return ((expected == claimed) and (claimed == computed))


def snapshot_installable(empty, same_digest):
    _contract_argument(empty, 'Bool')
    _contract_argument(same_digest, 'Bool')
    return (empty or same_digest)


def admission_floor(yes, eligible):
    _contract_argument(yes, 'Nat')
    _contract_argument(eligible, 'Nat')
    return ((2 <= yes) and ((eligible + eligible) <= ((yes + yes) + yes)))


def replica_can_advance(previous, next, same_digest):
    _contract_argument(previous, 'Nat')
    _contract_argument(next, 'Nat')
    _contract_argument(same_digest, 'Bool')
    return (same_digest and (next == (previous + 1)))


def replica_quorum(count, total):
    _contract_argument(count, 'Nat')
    _contract_argument(total, 'Nat')
    return ((total + total) < ((count + count) + count))


def exit_receipts_complete(assets, obligations, access):
    _contract_argument(assets, 'Bool')
    _contract_argument(obligations, 'Bool')
    _contract_argument(access, 'Bool')
    return (assets and obligations and access)


# END GENERATED VERIFIED GUARDS
