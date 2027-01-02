"""Grounded ER entity descriptors, Python type-hint reflection, and relationship verification."""

from __future__ import annotations

import dataclasses
import types
import typing
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Union, get_args, get_origin

from pytest_claims._model.diagram_models import (
    MAX_ENTITY_ATTRS,
    MAX_ENTITY_RELS,
    MAX_RULES_PER_ITEM,
    EntityAttribute,
    EntityConstraintFact,
    EntityFact,
    EntityRelationship,
    WireEntity,
    sanitize_diagram_group,
)
from pytest_claims._views.api import _get_active_collector, step
from pytest_claims._views.rules import Rule, run_single_rule, validate_rule

EntityKey = Literal["PK", "UK"]
KEY_PK: EntityKey = "PK"
KEY_UK: EntityKey = "UK"
_KEY_FK = "FK"

_COLLECTION_ORIGINS = (list, tuple, set, frozenset, Sequence)
_MAP_ORIGINS = (dict, Mapping)


@dataclass(frozen=True, slots=True)
class EntityConstraint:
    """Binds an execution-grounded `Rule` to zero or more projected attributes of an `Entity`."""

    rule: Rule
    fields: tuple[str, ...] = ()
    key: str = ""


def constrain(rule: Rule, *fields: str) -> EntityConstraint:
    """Bind a positive or negative `Rule` to zero or more projected attributes of an `Entity`."""
    return EntityConstraint(rule=rule, fields=tuple(fields))


def key(kind: EntityKey, rule: Rule, *fields: str) -> EntityConstraint:
    """Bind a `reject()` rule to one or more projected attributes and earn `PK` or `UK` badge."""
    if kind not in (KEY_PK, KEY_UK):
        raise ValueError(f"key: invalid EntityKey {kind!r}; expected 'PK' or 'UK'")
    return EntityConstraint(rule=rule, fields=tuple(fields), key=kind)


@dataclass(frozen=True, slots=True)
class Relationship:
    """Type-checked reference from one field of an `Entity` to another Python model type."""

    target: type[Any]
    field: str
    label: str = ""
    target_field: str = ""
    target_name: str = ""
    many: bool = False
    optional: bool = False
    rule: Rule | None = None


def rel(  # noqa: PLR0913 # public relationship descriptor constructor
    target: type[Any],
    field: str,
    *,
    label: str = "",
    target_field: str = "",
    target_name: str = "",
    many: bool = False,
    optional: bool = False,
    rule: Rule | None = None,
) -> Relationship:
    """Construct a type-checked `Relationship` targeting Python model class `target`."""
    if not isinstance(target, type):
        raise TypeError(f"rel: target must be a class/type, got {target!r}")
    return Relationship(
        target=target,
        field=field,
        label=label,
        target_field=target_field,
        target_name=target_name,
        many=many,
        optional=optional,
        rule=rule,
    )


def _resolve_hints_per_field(cls: type[Any], localns: dict[str, Any] | None) -> dict[str, Any]:
    raw_ann: dict[str, Any] = {}
    for base in reversed(cls.__mro__):
        base_ann = getattr(base, "__annotations__", None)
        if isinstance(base_ann, Mapping):
            raw_ann.update(base_ann)
    resolved: dict[str, Any] = {}
    for fname, ann in raw_ann.items():
        if not isinstance(ann, str):
            resolved[fname] = ann
            continue
        probe = type("_FieldProbe", (), {"__annotations__": {fname: ann}, "__module__": cls.__module__})
        try:
            resolved[fname] = typing.get_type_hints(probe, localns=localns)[fname]
        except Exception:  # noqa: BLE001 # preserve unresolved annotation only for this field
            resolved[fname] = ann
    return resolved


def _extract_class_fields(cls: type[Any], *, localns: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Extract `{field_name: type_annotation}` from dataclasses, TypedDicts, NamedTuples, or annotated classes."""
    if not isinstance(cls, type):
        raise TypeError(f"Entity model must be a class/type, got {cls!r}")
    ns = dict(localns) if localns else None
    try:
        hints = typing.get_type_hints(cls, localns=ns)
    except Exception:  # noqa: BLE001 # fall back per-field so one forward ref does not degrade sibling fields
        hints = _resolve_hints_per_field(cls, ns)

    if dataclasses.is_dataclass(cls):
        return {f.name: hints.get(f.name, f.type) for f in dataclasses.fields(cls)}
    if hasattr(cls, "model_fields") and isinstance(cls.model_fields, Mapping):
        return {name: hints.get(name, getattr(info, "annotation", Any)) for name, info in cls.model_fields.items()}
    if hints:
        return dict(hints)
    if hasattr(cls, "_fields") and isinstance(cls._fields, tuple):
        return {str(name): Any for name in cls._fields}
    raise ValueError(f"Entity model {cls.__name__!r} has no inspectable fields or type annotations")


def _unwrap_optional(tp: Any) -> tuple[Any, bool]:
    origin = get_origin(tp)
    if origin in (Union, types.UnionType):
        args = get_args(tp)
        non_none = [a for a in args if a is not type(None)]
        has_none = len(non_none) < len(args)
        if has_none and len(non_none) == 1:
            return non_none[0], True
        return tp, has_none
    return tp, False


def _unwrap_collection(tp: Any) -> tuple[Any, bool]:
    origin = get_origin(tp)
    if origin in _COLLECTION_ORIGINS:
        args = get_args(tp)
        if args:
            return args[0], True
        return Any, True
    return tp, False


_BUILTIN_ER_TYPES: dict[type[Any], str] = {
    str: "string",
    bool: "bool",
    int: "int",
    float: "float",
    bytes: "bytes",
    Path: "path",
}


def _format_er_type(tp: Any) -> tuple[str, bool]:
    inner, nullable = _unwrap_optional(tp)
    elem, is_many = _unwrap_collection(inner)
    if is_many:
        base_type, _ = _format_er_type(elem)
        return f"{base_type}[]", nullable

    origin = get_origin(inner)
    if origin in _MAP_ORIGINS:
        return "map", nullable
    if origin is Literal:
        return "string", nullable
    if isinstance(inner, type):
        builtin_name = _BUILTIN_ER_TYPES.get(inner)
        return (builtin_name if builtin_name is not None else str(inner.__name__)), nullable
    return (str(inner) if inner is not None else "any"), nullable


def _base_scalar_type(tp: Any) -> Any:
    inner, _ = _unwrap_optional(tp)
    elem, is_many = _unwrap_collection(inner)
    if is_many:
        inner, _ = _unwrap_optional(elem)
    return inner


def _types_compatible(src_tp: Any, dst_tp: Any) -> bool:
    a = _base_scalar_type(src_tp)
    b = _base_scalar_type(dst_tp)
    if a is Any or b is Any or a == b:
        return True
    if isinstance(a, type) and isinstance(b, type):
        return issubclass(a, b) or issubclass(b, a)
    return False


def _type_namespace(cls: type[Any]) -> str:
    mod = getattr(cls, "__module__", "")
    return "" if not isinstance(mod, str) or mod == "builtins" else mod


def _validate_constraint_key(
    caller: str, key_kind: str, raw_fields: Sequence[str], *, allow_fk: bool, rule_kind: str
) -> None:
    if not key_kind:
        return
    valid_key = key_kind in (KEY_PK, KEY_UK) or (allow_fk and key_kind == _KEY_FK)
    if not valid_key:
        if key_kind == _KEY_FK:
            raise ValueError(f"{caller}: FK constraints must be declared via rel(Target, ..., rule=reject(...))")
        raise ValueError(f"{caller}: invalid EntityKey {key_kind!r}; expected 'PK' or 'UK'")
    if rule_kind != "reject":
        raise ValueError(f"{caller}: key {key_kind!r} requires a reject() rule")
    if not raw_fields:
        raise ValueError(f"{caller}: key {key_kind!r} requires at least one attribute name")


def _resolve_constraint_fields(
    con: EntityConstraint,
    *,
    allow_fk: bool,
    rule_kind: str,
    all_fields: Mapping[str, Any],
    projected: set[str],
) -> tuple[str, ...]:
    caller = "Entity.verify"
    _validate_constraint_key(caller, con.key, con.fields, allow_fk=allow_fk, rule_kind=rule_kind)
    if not con.fields:
        return ()
    resolved: list[str] = []
    seen: set[str] = set()
    for raw in con.fields:
        clean = raw.strip()
        if not clean:
            raise ValueError(f"{caller}: constraint attribute name must not be empty")
        if clean not in all_fields:
            raise ValueError(f"{caller}: constraint attribute {clean!r} not found on model")
        if clean not in projected:
            raise ValueError(f"{caller}: constraint attribute {clean!r} must be listed in Entity.fields")
        if clean not in seen:
            seen.add(clean)
            resolved.append(clean)
    return tuple(sorted(resolved))


def _stamp_attribute_keys(
    attrs: list[EntityAttribute],
    attr_index: Mapping[str, int],
    verified: Sequence[EntityConstraintFact],
) -> tuple[EntityAttribute, ...]:
    key_badges: dict[int, set[str]] = {}
    for vc in verified:
        if vc.key in (KEY_PK, KEY_UK, _KEY_FK):
            for fname in vc.fields:
                if fname in attr_index:
                    key_badges.setdefault(attr_index[fname], set()).add(vc.key)
    return tuple(
        EntityAttribute(
            name=attr.name,
            type=attr.type,
            nullable=attr.nullable,
            keys=tuple(sorted(key_badges[idx])) if idx in key_badges else attr.keys,
        )
        for idx, attr in enumerate(attrs)
    )


@dataclass(frozen=True, slots=True)
class Entity:
    """Reusable grounded ER entity descriptor for a Python dataclass, TypedDict, or annotated class."""

    model: type[Any]
    fields: tuple[str, ...]
    group: str = ""
    name: str = ""
    description: str = ""
    relationships: tuple[Relationship, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.fields, tuple):
            object.__setattr__(self, "fields", tuple(self.fields))
        if not isinstance(self.relationships, tuple):
            object.__setattr__(self, "relationships", tuple(self.relationships))

    def with_relationships(self, *rels: Relationship) -> Entity:
        """Return a shallow copy with `rels` appended, keeping module-level descriptors immutable."""
        if not rels:
            return self
        return Entity(
            model=self.model,
            fields=self.fields,
            group=self.group,
            name=self.name,
            description=self.description,
            relationships=(*self.relationships, *rels),
        )

    def _extract_attributes(self, all_fields: Mapping[str, Any]) -> tuple[list[EntityAttribute], dict[str, int]]:
        if not self.fields:
            raise ValueError(f"Entity.verify({self.model.__name__}): Entity.fields is required")
        if len(self.fields) > MAX_ENTITY_ATTRS:
            raise ValueError(
                f"Entity.verify({self.model.__name__}): fields count {len(self.fields)} exceeds limit {MAX_ENTITY_ATTRS}"
            )
        attrs: list[EntityAttribute] = []
        attr_index: dict[str, int] = {}
        for raw_field in self.fields:
            fname = raw_field.strip()
            if not fname:
                raise ValueError(f"Entity.verify({self.model.__name__}): blank field name in Entity.fields")
            if fname not in all_fields:
                raise ValueError(
                    f"Entity.verify({self.model.__name__}): field {fname!r} not found on {self.model.__name__}"
                )
            if fname in attr_index:
                continue
            er_type, nullable = _format_er_type(all_fields[fname])
            attr_index[fname] = len(attrs)
            attrs.append(EntityAttribute(name=fname, type=er_type, nullable=nullable))
        return attrs, attr_index

    def _extract_one_relationship(
        self,
        entity_name: str,
        r: Relationship,
        all_fields: Mapping[str, Any],
        attr_index: Mapping[str, int],
        localns: Mapping[str, Any],
    ) -> tuple[EntityRelationship, tuple[EntityConstraint, bool] | None]:
        fname = r.field.strip()
        if not fname or fname not in all_fields:
            raise ValueError(f"Entity.verify({entity_name}): relationship field {r.field!r} not found on {entity_name}")
        src_tp = all_fields[fname]
        inner_src, src_nullable = _unwrap_optional(src_tp)
        elem_src, src_many = _unwrap_collection(inner_src)
        target_fields = _extract_class_fields(r.target, localns=localns)
        target_name = r.target_name.strip() or r.target.__name__
        target_ns = _type_namespace(r.target)
        target_field = r.target_field.strip()
        label = r.label.strip() or ("references" if target_field else "has")

        if target_field:
            if fname not in attr_index:
                raise ValueError(
                    f"Entity.verify({entity_name}): foreign-key field {fname!r} must be listed in Entity.fields"
                )
            if target_field not in target_fields:
                raise ValueError(
                    f"Entity.verify({entity_name}): target field {target_field!r} not found on {target_name}"
                )
            if not _types_compatible(src_tp, target_fields[target_field]):
                raise ValueError(
                    f"Entity.verify({entity_name}): field {fname!r} type is incompatible with {target_name}.{target_field}"
                )
            con_pair: tuple[EntityConstraint, bool] | None = None
            is_fk = False
            if r.rule is not None:
                checked = validate_rule("Entity.verify", r.rule)
                if checked.kind != "reject":
                    raise ValueError(
                        f"Entity.verify({entity_name}): foreign-key relationship {fname!r} requires a reject() rule"
                    )
                is_fk = True
                con_pair = (EntityConstraint(rule=checked, fields=(fname,), key=_KEY_FK), True)
            return (
                EntityRelationship(
                    from_entity=entity_name,
                    from_field=fname,
                    label=label,
                    to=target_name,
                    target_field=target_field,
                    to_namespace=target_ns,
                    foreign_key=is_fk,
                    many=r.many or src_many,
                    optional=r.optional or src_nullable,
                ),
                con_pair,
            )

        base_elem, _ = _unwrap_optional(elem_src if src_many else inner_src)
        if base_elem is not r.target:
            raise ValueError(f"Entity.verify({entity_name}): composition field {fname!r} does not hold {target_name}")
        comp_con = (
            (EntityConstraint(rule=validate_rule("Entity.verify", r.rule)), False) if r.rule is not None else None
        )
        return (
            EntityRelationship(
                from_entity=entity_name,
                from_field=fname,
                label=label,
                to=target_name,
                to_namespace=target_ns,
                many=r.many or src_many,
                optional=r.optional or src_nullable,
            ),
            comp_con,
        )

    def _extract_relationships(
        self,
        entity_name: str,
        all_fields: Mapping[str, Any],
        attr_index: Mapping[str, int],
        localns: Mapping[str, Any],
    ) -> tuple[list[EntityRelationship], list[tuple[EntityConstraint, bool]]]:
        if len(self.relationships) > MAX_ENTITY_RELS:
            raise ValueError(
                f"Entity.verify({entity_name}): relationships count {len(self.relationships)} exceeds limit {MAX_ENTITY_RELS}"
            )
        rels_out: list[EntityRelationship] = []
        rel_constraints: list[tuple[EntityConstraint, bool]] = []
        for r in self.relationships:
            rel_fact, con_pair = self._extract_one_relationship(entity_name, r, all_fields, attr_index, localns)
            rels_out.append(rel_fact)
            if con_pair is not None:
                rel_constraints.append(con_pair)
        return rels_out, rel_constraints

    def verify(self, *constraints: EntityConstraint) -> None:
        """Reflect `model`, check relationships, run all constraints, and record a grounded ER entity."""
        collector = _get_active_collector()
        default_slug = collector.module_slug if collector is not None else "default"
        clean_group = sanitize_diagram_group(self.group, default_slug)
        if collector is not None and self.description:
            collector.harvest_value(self.description)

        localns: dict[str, Any] = {self.model.__name__: self.model}
        for r in self.relationships:
            localns[r.target.__name__] = r.target
        all_fields = _extract_class_fields(self.model, localns=localns)
        entity_name = self.name.strip() or self.model.__name__
        attrs, attr_index = self._extract_attributes(all_fields)
        rels_out, rel_constraints = self._extract_relationships(entity_name, all_fields, attr_index, localns)

        tagged: list[tuple[EntityConstraint, bool]] = [
            *((con, False) for con in constraints),
            *rel_constraints,
        ]
        if not tagged:
            raise ValueError(
                f"Entity.verify({entity_name}): at least one constraint is required (unverified entity dumps are forbidden)"
            )
        if len(tagged) > MAX_RULES_PER_ITEM:
            raise ValueError(
                f"Entity.verify({entity_name}): constraints count {len(tagged)} exceeds limit {MAX_RULES_PER_ITEM}"
            )

        projected = set(attr_index)
        verified: list[EntityConstraintFact] = []
        with step(f"entity: {entity_name}"):
            for con, allow_fk in tagged:
                if not isinstance(con, EntityConstraint):
                    raise TypeError(f"Entity.verify({entity_name}): expected EntityConstraint")
                checked_rule = validate_rule("Entity.verify", con.rule)
                resolved_fields = _resolve_constraint_fields(
                    con,
                    allow_fk=allow_fk,
                    rule_kind=checked_rule.kind,
                    all_fields=all_fields,
                    projected=projected,
                )
                vr = run_single_rule("Entity.verify", checked_rule)
                verified.append(EntityConstraintFact(fields=resolved_fields, key=con.key, kind=vr.kind, label=vr.label))

        # Stamp PK, UK, and FK badges strictly after their reject() rules passed.
        final_attrs = _stamp_attribute_keys(attrs, attr_index, verified)
        fact = EntityFact(
            name=entity_name,
            namespace=_type_namespace(self.model),
            description=self.description.strip(),
            attributes=final_attrs,
            relationships=tuple(rels_out),
            constraints=tuple(verified),
        )
        if collector is not None:
            collector.add_entity(WireEntity(entity=fact, group=clean_group))


__all__ = [
    "KEY_PK",
    "KEY_UK",
    "Entity",
    "EntityConstraint",
    "EntityKey",
    "Relationship",
    "constrain",
    "key",
    "rel",
]
