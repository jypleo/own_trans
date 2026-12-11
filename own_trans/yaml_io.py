import yaml
from yaml.tokens import AliasToken, AnchorToken

from .errors import ConfigError

MAX_BYTES = 12 * 1024 * 1024


class UniqueLoader(yaml.SafeLoader):
    pass


def mapping(loader, node, deep=False):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str) or key in result:
            raise ConfigError("yaml_duplicate_or_non_string_key")
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)


def load_yaml(raw: bytes):
    if len(raw) > MAX_BYTES:
        raise ConfigError("yaml_too_large")
    try:
        if any(isinstance(token, (AliasToken, AnchorToken)) for token in yaml.scan(raw)):
            raise ConfigError("yaml_anchors_not_supported")
        value = yaml.load(raw.decode("utf-8-sig"), Loader=UniqueLoader)
    except (yaml.YAMLError, UnicodeError, RecursionError, ValueError):
        raise ConfigError("invalid_yaml") from None
    if not isinstance(value, dict):
        raise ConfigError("yaml_root_must_be_mapping")
    return value
