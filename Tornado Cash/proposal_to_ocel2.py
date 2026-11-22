"""Tornado Cash ROOT JSON -> OCEL 2.0 JSON.

The mapping in Schema_OCEL2_Tornado_Cash_Aggiornato is implemented explicitly:
only the documented ROOT projection is read, unidentified activities are dropped,
and no transaction object is introduced.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Iterable


SOURCE_FILE = (
    "logs_senza_internalTxs_calls/"
    "0x5efda50f22d34f262c29268506c5fa42cb56a1ce.json"
)
OUTPUT_FILE = "ocel2_tornado_cash_governance.json"
REPORT_FILE = "ocel2_tornado_cash_validation_report.json"

# The record is projected onto this allowlist before any transformation.
ROOT_FIELDS = (
    "functionName", "transactionHash", "sender", "timestamp", "blockNumber",
    "gasUsed", "value", "contractAddress", "inputs", "events",
)

OBJECT_TYPES = (
    "Proposal", "Account", "StakingPosition", "Delegation", "Vote",
    "TornadoInstance", "Stream", "ENSRecord",
)

# OCEL JSON accepts string/time/integer/float/boolean. uint256 values and maps
# are strings so downstream JSON readers cannot silently round them.
OBJECT_ATTRIBUTE_SCHEMA: dict[str, tuple[tuple[str, str], ...]] = {
    "Proposal": (
        ("proposalDescription", "string"), ("proposalStartTime", "string"),
        ("proposalEndTime", "string"), ("proposalExecutedAt", "time"),
        ("proposalTarget", "string"), ("proposalStatus", "string"),
    ),
    "Account": (("accountAddress", "string"),),
    "StakingPosition": (
        ("stakingFirstObservedAt", "time"),
        ("stakingLastRewardUpdateAt", "time"),
        ("stakingNetDeltaObserved", "string"),
    ),
    "Delegation": (
        ("delegationStartedAt", "time"), ("delegationEndedAt", "time"),
        ("delegationStatus", "string"),
    ),
    "Vote": (("voteSupport", "boolean"), ("voteWeight", "string")),
    "TornadoInstance": (
        ("instanceState", "string"), ("instanceRate", "string"),
    ),
    "Stream": (
        ("streamDeposit", "string"), ("streamTokenAddress", "string"),
        ("streamStartTime", "string"), ("streamStopTime", "string"),
        ("streamSenderBalanceOnCancel", "string"),
        ("streamRecipientBalanceOnCancel", "string"),
        ("streamStatus", "string"),
    ),
    "ENSRecord": (
        ("ensContenthash", "string"), ("ensResolver", "string"),
        ("ensAddressDefault", "string"),
    ),
}

CALL_NAMES = (
    "lock", "unlock", "castDelegatedVote", "lockWithApproval", "delegate",
    "execute", "propose", "undelegate", "proposeByDelegate", "Transfer",
    "withdrawFromHelper",
)
LOG_NAMES = (
    "Approval", "Transfer", "RewardUpdateSuccessful", "Voted",
    "ProposalCreated", "ContenthashChanged", "Delegated",
    "InstanceStateUpdated", "ProposalExecuted", "NewOwner", "NewResolver",
    "Undelegated", "RateChanged", "CreateStream", "Upgraded", "AddrChanged",
    "AddressChanged", "CancelStream", "Released", "NewAuction", "NewUser",
    "OwnershipTransferred", "RewardAdded", "Unpaused", "UserRegistration",
)
CALL_EVENT_TYPES = tuple(f"Call::{name}" for name in CALL_NAMES)
# Blockchain logs remain ROOT evidence for objects and relationships, but only
# decoded functionName values are materialized as OCEL events.
EVENT_TYPES = CALL_EVENT_TYPES
VALID_CALL_NAMES = frozenset(CALL_NAMES)
VALID_LOG_NAMES = frozenset(LOG_NAMES)

BASE_EVENT_ATTRIBUTE_SCHEMA = (
    ("blockNumber", "integer"), ("sender", "string"),
    ("gasUsed", "integer"), ("value", "string"),
)
EXTRA_EVENT_ATTRIBUTE_SCHEMA: dict[str, tuple[tuple[str, str], ...]] = {
    "lock": (
        ("deadline", "string"), ("v", "string"), ("r", "string"),
        ("s", "string"), ("transferAmount", "string"),
        ("allowanceValueBeforeTransfer", "string"),
        ("allowanceValueAfterTransfer", "string"),
    ),
    "lockWithApproval": (
        ("allowanceValue", "string"), ("transferAmount", "string"),
    ),
    "unlock": (("transferAmount", "string"),),
    "castDelegatedVote": (("from", "string"),),
    "delegate": (),
    "undelegate": (),
    "propose": (),
    "proposeByDelegate": (),
    "execute": (
        ("releasedAmount", "string"),
        ("rewardAddedAmount", "string"),
        ("upgradedImplementation", "string"),
        ("registeredUserId", "string"),
    ),
    "withdrawFromHelper": (("amount", "string"),),
    "Transfer": (),
}
EVENT_ATTRIBUTE_SCHEMA: dict[str, tuple[tuple[str, str], ...]] = {
    f"Call::{function_name}": (
        BASE_EVENT_ATTRIBUTE_SCHEMA
        + EXTRA_EVENT_ATTRIBUTE_SCHEMA[function_name]
    )
    for function_name in CALL_NAMES
}

# Roles: event means retain on Call; object/relation fields are not duplicated
# unless their destination cannot be resolved at runtime.
INPUT_ROLES: dict[str, dict[str, str]] = {
    "lock": {"amount": "event", "deadline": "event", "owner": "relation",
             "r": "event", "s": "event", "v": "event"},
    "unlock": {"amount": "event"},
    "castDelegatedVote": {"from": "event", "proposalId": "relation",
                          "support": "event"},
    "lockWithApproval": {"amount": "event"},
    "delegate": {"to": "relation"},
    "execute": {"proposalId": "relation"},
    "propose": {"description": "object", "target": "object"},
    "proposeByDelegate": {"description": "object", "from": "relation",
                          "target": "object"},
    "withdrawFromHelper": {"amount": "event"},
}
EXPECTED_INPUT_PAIRS = frozenset(
    (function_name, input_name)
    for function_name, fields in INPUT_ROLES.items()
    for input_name in fields
)

# Complete Log_Mapping coverage. "event+relation" is an intentional dual role.
LOG_FIELD_ROLES: dict[str, dict[str, str]] = {
    "Approval": {"amount": "event", "guy": "relation", "owner": "relation",
                 "spender": "relation", "src": "relation", "value": "event",
                 "wad": "event"},
    "Transfer": {"from": "relation", "to": "relation", "value": "event"},
    "RewardUpdateSuccessful": {"account": "relation"},
    "Voted": {"proposalId": "relation", "support": "object",
              "voter": "relation", "votes": "object"},
    "ProposalCreated": {"description": "object", "endTime": "object",
                        "proposer": "relation", "startTime": "object",
                        "target": "object"},
    "ContenthashChanged": {"hash": "object", "node": "relation"},
    "Delegated": {"account": "relation", "to": "relation"},
    "InstanceStateUpdated": {"instance": "relation", "state": "object"},
    "ProposalExecuted": {"proposalId": "relation"},
    "NewOwner": {"label": "event", "node": "relation",
                 "owner": "event+relation"},
    "NewResolver": {"node": "relation", "resolver": "object"},
    "Undelegated": {"account": "relation", "from": "relation"},
    "RateChanged": {"instance": "relation", "value": "object"},
    "CreateStream": {"deposit": "object", "recipient": "relation",
                     "sender": "relation", "startTime": "object",
                     "stopTime": "object", "streamId": "relation",
                     "tokenAddress": "object"},
    "Upgraded": {"implementation": "event"},
    "AddrChanged": {"a": "object", "node": "relation"},
    "AddressChanged": {"coinType": "object", "newAddress": "object",
                       "node": "relation"},
    "CancelStream": {"recipient": "relation", "recipientBalance": "object",
                     "sender": "relation", "senderBalance": "object",
                     "streamId": "relation"},
    "Released": {"amount": "event"},
    "NewAuction": {
        "_auctionedSellAmount": "event", "_auctioningToken": "event",
        "_biddingToken": "event", "_minBuyAmount": "event",
        "allowListContract": "event", "allowListData": "event",
        "auctionEndDate": "event", "auctionId": "event",
        "minFundingThreshold": "event",
        "minimumBiddingAmountPerOrder": "event",
        "orderCancellationEndDate": "event", "userId": "event",
    },
    "NewUser": {"userAddress": "event", "userId": "event"},
    "OwnershipTransferred": {"newOwner": "event+relation",
                             "previousOwner": "event+relation"},
    "RewardAdded": {"reward": "event"},
    "Unpaused": {"account": "event+relation"},
    "UserRegistration": {"user": "event", "userId": "event"},
}
EXPECTED_LOG_FIELDS = frozenset(
    (event_name, field_name)
    for event_name, fields in LOG_FIELD_ROLES.items()
    for field_name in fields
)

ADDRESS_FIELDS = frozenset({
    "sender", "owner", "spender", "src", "guy", "from", "to", "voter",
    "proposer", "target", "account", "instance", "recipient", "tokenAddress",
    "resolver", "a", "implementation", "userAddress", "newOwner",
    "previousOwner", "user", "allowListContract", "_auctioningToken",
    "_biddingToken",
})
RESERVED_ABI_FIELDS = frozenset({"__length__", "length"})
OBJECT_TYPE_INDEX = {name: index for index, name in enumerate(OBJECT_TYPES)}


@dataclass(frozen=True)
class PreparedLog:
    index: int
    name: str
    values: dict[str, Any]
    event_from: Any


@dataclass(frozen=True)
class PreparedRecord:
    position: int
    transaction_hash: str
    function_name: str | None
    timestamp: str
    timestamp_value: datetime
    block_number: Any
    block_sort_value: tuple[int, Decimal | str]
    gas_used: Any
    value: Any
    sender: Any
    inputs: tuple[tuple[str, Any], ...]
    logs: tuple[PreparedLog, ...]


@dataclass(frozen=True)
class ApprovalObservation:
    index: int
    emitter: str | None
    owner: str | None
    values: tuple[str, ...]


@dataclass(frozen=True)
class TransferObservation:
    index: int
    emitter: str | None
    source: str | None
    values: tuple[str, ...]


class IssueCollector:
    """Aggregate repeated issues and retain only small diagnostic samples."""

    def __init__(self, sample_limit: int = 8) -> None:
        self.sample_limit = sample_limit
        self._items: OrderedDict[str, dict[str, Any]] = OrderedDict()

    @staticmethod
    def _compact(value: Any) -> Any:
        if isinstance(value, str) and len(value) > 240:
            return value[:237] + "..."
        if isinstance(value, Decimal):
            return str(value)
        if isinstance(value, (list, tuple)):
            return [IssueCollector._compact(item) for item in value[:12]]
        if isinstance(value, dict):
            return {str(key): IssueCollector._compact(item)
                    for key, item in list(value.items())[:12]}
        return value

    def add(self, code: str, message: str, *, severity: str = "warning",
            **context: Any) -> None:
        item = self._items.setdefault(code, {
            "code": code, "severity": severity, "message": message,
            "count": 0, "samples": [],
        })
        item["count"] += 1
        if context and len(item["samples"]) < self.sample_limit:
            item["samples"].append(self._compact(context))

    def as_list(self) -> list[dict[str, Any]]:
        return list(self._items.values())


def _has_value(value: Any) -> bool:
    return value is not None and (not isinstance(value, str) or bool(value.strip()))


def _is_named_field(name: Any) -> bool:
    text = "" if name is None else str(name)
    return bool(text) and text not in RESERVED_ABI_FIELDS and not text.isdigit()


def _timestamp(value: Any) -> tuple[str, datetime] | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    utc_value = parsed.astimezone(timezone.utc)
    return utc_value.isoformat().replace("+00:00", "Z"), utc_value


def _block_sort(value: Any) -> tuple[int, Decimal | str]:
    if isinstance(value, bool):
        return 1, str(value)
    if isinstance(value, (int, Decimal)):
        return 0, Decimal(value)
    if isinstance(value, str):
        try:
            return 0, Decimal(value)
        except InvalidOperation:
            pass
    return 1, str(value)


def _address(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    body = text[2:] if text.lower().startswith("0x") else text
    if len(body) != 40 or any(char not in "0123456789abcdefABCDEF" for char in body):
        return None
    return "0x" + body.lower()


def _address_value(value: Any) -> Any:
    if isinstance(value, list):
        return [_address_value(item) for item in value]
    return _address(value) or value


def _field_value(field_name: str, value: Any) -> Any:
    return _address_value(value) if field_name in ADDRESS_FIELDS else value


def _component(value: Any) -> str | None:
    if not _has_value(value) or isinstance(value, bool):
        return None
    if isinstance(value, (int, Decimal)):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    return value if isinstance(value, str) else None


def _node(value: Any) -> str | None:
    component = _component(value)
    return component.lower() if component and component.lower().startswith("0x") else component


def _uint(value: Any) -> str | None:
    return _component(value)


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, (list, tuple)):
        normalized = [_json_safe(item) for item in value]
        return json.dumps(normalized, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, dict):
        normalized = {str(key): _json_safe(item) for key, item in value.items()}
        return json.dumps(normalized, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"))
    return str(value)


def _coerce(value: Any, ocel_type: str) -> Any:
    if ocel_type == "string":
        return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    if ocel_type == "float" and isinstance(value, int) and not isinstance(value, bool):
        return float(value)
    return value


def _canonical(value: Any) -> str:
    return json.dumps(_json_safe(value), ensure_ascii=False, sort_keys=True)


def _collapse_values(values: Iterable[str]) -> str | list[str] | None:
    ordered = list(values)
    if not ordered:
        return None
    return ordered[0] if len(ordered) == 1 else ordered


class OcelBuilder:
    def __init__(self, issues: IssueCollector) -> None:
        self.issues = issues
        self.objects: dict[str, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []
        self.events_by_id: dict[str, dict[str, Any]] = {}
        self.event_schemas: dict[str, OrderedDict[str, str]] = {
            name: OrderedDict(EVENT_ATTRIBUTE_SCHEMA[name])
            for name in EVENT_TYPES
        }
        self._oa_keys: dict[str, set[tuple[str, str, str]]] = defaultdict(set)
        self._o2o_keys: dict[str, set[tuple[str, str]]] = defaultdict(set)
        self._e2o_keys: dict[str, set[tuple[str, str]]] = defaultdict(set)

    def object(self, object_id: str, object_type: str) -> str:
        existing = self.objects.get(object_id)
        if existing is None:
            self.objects[object_id] = {
                "id": object_id, "type": object_type,
                "attributes": [], "relationships": [],
            }
        elif existing["type"] != object_type:
            self.issues.add("object_id_type_collision",
                            "Uno stesso ID risolve a tipi oggetto diversi.",
                            severity="error", objectId=object_id,
                            existingType=existing["type"], requestedType=object_type)
        return object_id

    def object_attribute(self, object_id: str, name: str, value: Any,
                         when: str) -> bool:
        if not _has_value(value):
            return False
        obj = self.objects[object_id]
        attribute_type = dict(OBJECT_ATTRIBUTE_SCHEMA[obj["type"]]).get(name)
        if attribute_type is None:
            self.issues.add("undeclared_object_attribute",
                            "Attributo oggetto non dichiarato nel mapping.",
                            severity="error", objectId=object_id, attribute=name)
            return False
        safe_value = _coerce(_json_safe(value), attribute_type)
        key = name, when, _canonical(safe_value)
        if key not in self._oa_keys[object_id]:
            self._oa_keys[object_id].add(key)
            obj["attributes"].append({"name": name, "time": when,
                                      "value": safe_value})
        return True

    def o2o(self, source: str, qualifier: str, target: str) -> bool:
        if source not in self.objects or target not in self.objects:
            self.issues.add("unresolved_o2o_target",
                            "Relazione O2O verso oggetto non materializzato.",
                            severity="error", sourceId=source,
                            qualifier=qualifier, targetId=target)
            return False
        key = qualifier, target
        if key not in self._o2o_keys[source]:
            self._o2o_keys[source].add(key)
            self.objects[source]["relationships"].append(
                {"objectId": target, "qualifier": qualifier})
        return True

    def event(self, event_id: str, event_type: str, when: str,
              attributes: Iterable[tuple[str, Any]]) -> dict[str, Any] | None:
        if event_id in self.events_by_id:
            self.issues.add("duplicate_event_id",
                            "ID evento duplicato; il duplicato è escluso.",
                            severity="error", eventId=event_id,
                            eventType=event_type)
            return None
        event = {"id": event_id, "type": event_type, "time": when,
                 "attributes": [], "relationships": []}
        self.events.append(event)
        self.events_by_id[event_id] = event
        for name, value in attributes:
            self.event_attribute(event, name, value)
        return event

    def event_attribute(self, event: dict[str, Any] | None, name: str,
                        value: Any, *, allow_empty: bool = False) -> bool:
        if (event is None or value is None
                or (not allow_empty and not _has_value(value))):
            return False
        if any(item["name"] == name for item in event["attributes"]):
            self.issues.add("duplicate_event_attribute",
                            "Attributo evento duplicato; è mantenuto il primo.",
                            eventId=event["id"], attribute=name)
            return False
        schema = self.event_schemas[event["type"]]
        attribute_type = schema.get(name)
        if attribute_type is None:
            self.issues.add("undeclared_event_attribute",
                            "Attributo evento non dichiarato nel mapping.",
                            severity="error", eventId=event["id"],
                            eventType=event["type"], attribute=name)
            return False
        safe_value = _coerce(_json_safe(value), attribute_type)
        event["attributes"].append({"name": name, "value": safe_value})
        return True

    def e2o(self, event: dict[str, Any] | None, qualifier: str,
            object_id: str | None) -> bool:
        if event is None or object_id is None:
            return False
        if object_id not in self.objects:
            self.issues.add("unresolved_e2o_target",
                            "Relazione E2O verso oggetto non materializzato.",
                            severity="error", eventId=event["id"],
                            qualifier=qualifier, objectId=object_id)
            return False
        key = qualifier, object_id
        if key not in self._e2o_keys[event["id"]]:
            self._e2o_keys[event["id"]].add(key)
            event["relationships"].append(
                {"objectId": object_id, "qualifier": qualifier})
        return True

    def finalize(self) -> dict[str, Any]:
        for event in self.events:
            schema = self.event_schemas[event["type"]]
            for attribute in event["attributes"]:
                attribute["value"] = _coerce(
                    attribute["value"], schema[attribute["name"]])
            event["relationships"].sort(
                key=lambda rel: (rel["qualifier"], rel["objectId"]))
        objects = sorted(self.objects.values(),
                         key=lambda obj: (OBJECT_TYPE_INDEX[obj["type"]], obj["id"]))
        for obj in objects:
            obj["attributes"].sort(
                key=lambda attribute: _timestamp(attribute["time"])[1])
            obj["relationships"].sort(
                key=lambda rel: (rel["qualifier"], rel["objectId"]))
        return {
            "objectTypes": [
                {"name": name, "attributes": [
                    {"name": attr, "type": kind}
                    for attr, kind in OBJECT_ATTRIBUTE_SCHEMA[name]
                ]} for name in OBJECT_TYPES
            ],
            "eventTypes": [
                {"name": name, "attributes": [
                    {"name": attr, "type": kind}
                    for attr, kind in self.event_schemas[name].items()
                ]} for name in EVENT_TYPES
            ],
            "objects": objects,
            "events": self.events,
        }


class TornadoConverter:
    def __init__(self) -> None:
        self.issues = IssueCollector()
        self.builder = OcelBuilder(self.issues)
        self.input_counts: Counter[tuple[str, str]] = Counter()
        self.log_field_counts: Counter[tuple[str, str]] = Counter()
        self.function_counts: Counter[str] = Counter()
        self.log_counts: Counter[str] = Counter()
        self.open_delegations: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.staking_deltas: dict[str, Decimal] = defaultdict(Decimal)
        self.proposals_with_observed_vote: set[str] = set()
        self._record_accounts: set[str] = set()
        self.source_records = 0

    def _prepare(self, raw_log: Any) -> list[PreparedRecord]:
        if not isinstance(raw_log, list):
            raise ValueError("La radice del JSON deve essere un array di record ROOT.")
        self.source_records = len(raw_log)
        result: list[PreparedRecord] = []
        for position, raw in enumerate(raw_log):
            if not isinstance(raw, dict):
                self.issues.add("invalid_record", "Record ROOT non oggetto; escluso.",
                                severity="error", recordPosition=position)
                continue
            record = {name: raw.get(name) for name in ROOT_FIELDS}
            tx_hash = record["transactionHash"]
            if not isinstance(tx_hash, str) or not tx_hash:
                self.issues.add("missing_transaction_hash",
                                "Chiave necessaria all'ID Call mancante; record escluso.",
                                severity="error", recordPosition=position)
                continue
            parsed_time = _timestamp(record["timestamp"])
            if parsed_time is None:
                self.issues.add("invalid_timestamp",
                                "Timestamp ROOT non ISO 8601 con fuso; record escluso.",
                                severity="error", recordPosition=position,
                                transactionHash=tx_hash,
                                timestamp=record["timestamp"])
                continue
            timestamp, timestamp_value = parsed_time

            raw_function = record["functionName"]
            # The source contains four occurrences of the misspelled decoded
            # function name "Tranfer". Normalize them to the intended activity.
            normalized_function = (
                "Transfer" if raw_function == "Tranfer" else raw_function
            )
            function_name = (
                normalized_function
                if isinstance(normalized_function, str)
                and normalized_function in VALID_CALL_NAMES
                else None
            )
            if function_name is None:
                self.issues.add("discarded_function_name",
                                "functionName non decodificata o fuori mapping; Call esclusa.",
                                recordPosition=position, transactionHash=tx_hash,
                                functionName=raw_function)
            else:
                self.function_counts[function_name] += 1

            inputs: list[tuple[str, Any]] = []
            raw_inputs = record["inputs"] if record["inputs"] is not None else []
            if not isinstance(raw_inputs, list):
                self.issues.add("invalid_inputs_container",
                                "record.inputs non array; input ignorati.",
                                transactionHash=tx_hash)
                raw_inputs = []
            seen_inputs: set[str] = set()
            for input_index, item in enumerate(raw_inputs):
                if not isinstance(item, dict):
                    self.issues.add("invalid_input", "Input ROOT non oggetto; escluso.",
                                    transactionHash=tx_hash, inputIndex=input_index)
                    continue
                name = item.get("inputName")
                if not isinstance(name, str) or not name:
                    self.issues.add("invalid_input_name", "inputName vuoto; escluso.",
                                    transactionHash=tx_hash, inputIndex=input_index)
                    continue
                if name in seen_inputs:
                    self.issues.add("duplicate_input_name",
                                    "inputName duplicato nella stessa Call.",
                                    transactionHash=tx_hash, inputName=name)
                seen_inputs.add(name)
                inputs.append((name, item.get("inputValue")))
                if function_name:
                    self.input_counts[(function_name, name)] += 1

            logs: list[PreparedLog] = []
            raw_events = record["events"] if record["events"] is not None else []
            if not isinstance(raw_events, list):
                self.issues.add("invalid_events_container",
                                "record.events non array; log ignorati.",
                                transactionHash=tx_hash)
                raw_events = []
            for event_index, raw_event in enumerate(raw_events):
                if not isinstance(raw_event, dict):
                    self.issues.add("invalid_log", "Log ROOT non oggetto; escluso.",
                                    transactionHash=tx_hash, eventIndex=event_index)
                    continue
                name = raw_event.get("eventName")
                if not isinstance(name, str) or name not in VALID_LOG_NAMES:
                    self.issues.add("discarded_log_name",
                                    "eventName non decodificato o fuori mapping; Log escluso.",
                                    transactionHash=tx_hash, eventIndex=event_index,
                                    eventName=name)
                    continue
                raw_values = raw_event.get("eventValues")
                if raw_values is None:
                    values: dict[str, Any] = {}
                elif isinstance(raw_values, dict):
                    values = {str(key): value for key, value in raw_values.items()}
                elif isinstance(raw_values, list):
                    values = {f"eventValue_{index}": value
                              for index, value in enumerate(raw_values)}
                    self.issues.add("list_event_values",
                                    "eventValues array; valori mantenuti per indice.",
                                    transactionHash=tx_hash, eventIndex=event_index,
                                    eventName=name)
                else:
                    values = {}
                    self.issues.add("invalid_event_values",
                                    "eventValues non oggetto/array; mapping vuoto.",
                                    transactionHash=tx_hash, eventIndex=event_index,
                                    eventName=name)
                for field_name in values:
                    if _is_named_field(field_name):
                        self.log_field_counts[(name, field_name)] += 1
                self.log_counts[name] += 1
                logs.append(PreparedLog(event_index, name, values,
                                        raw_event.get("eventFrom")))

            result.append(PreparedRecord(
                position, tx_hash, function_name, timestamp, timestamp_value,
                record["blockNumber"], _block_sort(record["blockNumber"]),
                record["gasUsed"], record["value"], record["sender"],
                tuple(inputs), tuple(logs),
            ))
        result.sort(key=lambda item: (
            item.timestamp_value, item.block_sort_value, item.position,
        ))
        return result

    def _account(self, value: Any, *, when: str, **context: Any) -> str | None:
        address = _address(value)
        if address is None:
            if _has_value(value):
                self.issues.add("invalid_ethereum_address",
                                "Valore usato come indirizzo Ethereum non valido.",
                                value=value, **context)
            return None
        account_id = f"account:{address}"
        is_new = account_id not in self.builder.objects
        self.builder.object(account_id, "Account")
        if is_new:
            self.builder.object_attribute(
                account_id, "accountAddress", address, when)
        self._record_accounts.add(account_id)
        return account_id

    def _stake(self, value: Any, *, when: str,
               **context: Any) -> tuple[str, str] | None:
        account_id = self._account(value, when=when, **context)
        if account_id is None:
            return None
        stake_id = f"stake:{account_id.removeprefix('account:')}"
        is_new = stake_id not in self.builder.objects
        self.builder.object(stake_id, "StakingPosition")
        if is_new:
            # OCEL has no separate object-creation timestamp. Recording the
            # first observation prevents a later reward update from being
            # misread as the beginning of the position's history, without
            # inventing an initial balance or reward snapshot.
            self.builder.object_attribute(
                stake_id, "stakingFirstObservedAt", when, when)
        self.builder.o2o(stake_id, "belongs_to", account_id)
        return stake_id, account_id

    def _proposal(self, value: Any) -> str | None:
        proposal_key = _component(value)
        if proposal_key is None:
            return None
        return self.builder.object(f"proposal:{proposal_key}", "Proposal")

    def _ens(self, value: Any) -> str | None:
        node = _node(value)
        return self.builder.object(f"ens:{node}", "ENSRecord") if node else None

    def _alias_address(self, values: dict[str, Any], names: tuple[str, ...],
                       record: PreparedRecord, log: PreparedLog) -> str | None:
        candidates = list(dict.fromkeys(
            address for address in (_address(values.get(name)) for name in names)
            if address is not None
        ))
        if len(candidates) > 1:
            self.issues.add("ambiguous_abi_alias",
                            "Alias ABI equivalenti hanno valori diversi; ID non creato.",
                            transactionHash=record.transaction_hash,
                            eventIndex=log.index, fields=names, values=candidates)
            return None
        return candidates[0] if candidates else None

    @staticmethod
    def _remember(refs: dict[str, list[str]], kind: str,
                  object_id: str | None) -> None:
        if object_id and object_id not in refs[kind]:
            refs[kind].append(object_id)

    def _process_log(self, record: PreparedRecord, log: PreparedLog,
                     event: dict[str, Any],
                     inputs: dict[str, Any], refs: dict[str, list[str]],
                     affected: dict[str, list[str]],
                     approval_observations: list[ApprovalObservation],
                     transfer_observations: list[TransferObservation],
                     derived_event_values: dict[str, list[str]],
                     ) -> str | None:
        values = log.values
        resolved: set[str] = set()
        matched_delegation: str | None = None

        if log.name == "Approval":
            owner = self._alias_address(
                values, ("owner", "src"), record, log)
            self._alias_address(values, ("spender", "guy"), record, log)
            for field_name, qualifier in (
                ("owner", "participates_as_owner"),
                ("spender", "participates_as_spender"),
                ("src", "participates_as_src"), ("guy", "participates_as_guy"),
            ):
                account_id = self._account(values.get(field_name),
                                           when=record.timestamp,
                                           transactionHash=record.transaction_hash,
                                           eventIndex=log.index, field=field_name)
                if account_id:
                    resolved.add(field_name)
                    self.builder.e2o(event, qualifier, account_id)
            amounts = [(name, values[name]) for name in ("value", "amount", "wad")
                       if _has_value(values.get(name))]
            normalized_values: list[str] = []
            seen_alias_values: set[str] = set()
            for field_name, raw_value in amounts:
                normalized = _uint(raw_value)
                if normalized is None:
                    self.issues.add(
                        "invalid_allowance_value",
                        "Valore Approval non serializzabile come uint256.",
                        transactionHash=record.transaction_hash,
                        eventIndex=log.index, field=field_name,
                        value=raw_value)
                    continue
                canonical = _canonical(normalized)
                if canonical not in seen_alias_values:
                    seen_alias_values.add(canonical)
                    normalized_values.append(normalized)
            if len(normalized_values) > 1:
                self.issues.add("ambiguous_allowance_value",
                                "Varianti ABI Approval non coincidono; tutti i valori sono conservati.",
                                transactionHash=record.transaction_hash,
                                eventIndex=log.index,
                                values=normalized_values)
            if normalized_values:
                approval_observations.append(ApprovalObservation(
                    log.index, _address(log.event_from), owner,
                    tuple(normalized_values)))
            resolved.update(name for name, _ in amounts)

        elif log.name == "Transfer":
            for field_name, qualifier in (("from", "participates_as_from"),
                                          ("to", "participates_as_to")):
                account_id = self._account(values.get(field_name),
                                           when=record.timestamp,
                                           transactionHash=record.transaction_hash,
                                           eventIndex=log.index, field=field_name)
                if account_id:
                    resolved.add(field_name)
                    self.builder.e2o(event, qualifier, account_id)
            if _has_value(values.get("value")):
                transfer_value = _uint(values["value"])
                if transfer_value is None:
                    self.issues.add(
                        "invalid_transfer_value",
                        "Transfer.value non serializzabile come uint256.",
                        transactionHash=record.transaction_hash,
                        eventIndex=log.index, value=values.get("value"))
                else:
                    transfer_observations.append(TransferObservation(
                        log.index, _address(log.event_from),
                        _address(values.get("from")), (transfer_value,)))
                    resolved.add("value")

        elif log.name == "RewardUpdateSuccessful":
            stake_data = self._stake(values.get("account"),
                                     when=record.timestamp,
                                     transactionHash=record.transaction_hash,
                                     eventIndex=log.index, field="account")
            if stake_data:
                stake_id, account_id = stake_data
                resolved.add("account")
                self.builder.object_attribute(stake_id, "stakingLastRewardUpdateAt",
                                              record.timestamp, record.timestamp)
                self.builder.e2o(event, "participates_as_account", account_id)
                self.builder.e2o(event, "updates_reward", stake_id)
                self._remember(refs, "StakingPosition", stake_id)

        elif log.name == "Voted":
            vote_id = self.builder.object(
                f"vote:{record.transaction_hash}:{log.index}", "Vote")
            self._remember(refs, "Vote", vote_id)
            self.builder.e2o(event, "records_vote", vote_id)
            if isinstance(values.get("support"), bool):
                self.builder.object_attribute(vote_id, "voteSupport",
                                              values["support"], record.timestamp)
                resolved.add("support")
            elif _has_value(values.get("support")):
                self.issues.add("invalid_vote_support", "Voted.support non booleano.",
                                transactionHash=record.transaction_hash,
                                eventIndex=log.index, value=values.get("support"))
            if _has_value(values.get("votes")):
                self.builder.object_attribute(vote_id, "voteWeight",
                                              _uint(values["votes"]), record.timestamp)
                resolved.add("votes")
            proposal_id = self._proposal(values.get("proposalId"))
            if proposal_id:
                resolved.add("proposalId")
                if proposal_id not in self.proposals_with_observed_vote:
                    self.builder.object_attribute(
                        proposal_id, "proposalStatus", "VOTED", record.timestamp)
                    self.proposals_with_observed_vote.add(proposal_id)
                self.builder.o2o(vote_id, "for_proposal", proposal_id)
                self.builder.e2o(event, "updates_or_references", proposal_id)
                self._remember(refs, "Proposal", proposal_id)
            voter_id = self._account(values.get("voter"),
                                     when=record.timestamp,
                                     transactionHash=record.transaction_hash,
                                     eventIndex=log.index, field="voter")
            if voter_id:
                resolved.add("voter")
                self.builder.o2o(vote_id, "cast_by", voter_id)
                self.builder.e2o(event, "participates_as_voter", voter_id)

        elif log.name == "ProposalCreated":
            proposal_id = self._proposal(values.get("0"))
            if proposal_id is None:
                self.issues.add("missing_proposal_created_id",
                                "ProposalCreated.eventValues['0'] mancante; ID non inventato.",
                                transactionHash=record.transaction_hash,
                                eventIndex=log.index)
            else:
                self._remember(refs, "Proposal", proposal_id)
                self.builder.e2o(event, "updates_or_references", proposal_id)
                self.builder.e2o(event, "defines", proposal_id)
                self.builder.object_attribute(
                    proposal_id, "proposalStatus", "CREATED", record.timestamp)
                description = values.get("description")
                fallback_description = inputs.get("description")
                if _has_value(description):
                    self.builder.object_attribute(proposal_id, "proposalDescription",
                                                  description, record.timestamp)
                    resolved.add("description")
                    if (_has_value(fallback_description)
                            and description != fallback_description):
                        self.issues.add("proposal_description_mismatch",
                                        "Input e log differiscono; prevale ProposalCreated.",
                                        transactionHash=record.transaction_hash,
                                        eventIndex=log.index)
                elif _has_value(fallback_description):
                    self.builder.object_attribute(proposal_id, "proposalDescription",
                                                  fallback_description, record.timestamp)
                for field_name, attribute_name in (
                    ("startTime", "proposalStartTime"),
                    ("endTime", "proposalEndTime"),
                ):
                    if _has_value(values.get(field_name)):
                        self.builder.object_attribute(proposal_id, attribute_name,
                                                      _uint(values[field_name]),
                                                      record.timestamp)
                        resolved.add(field_name)
                proposer_id = self._account(values.get("proposer"),
                                            when=record.timestamp,
                                            transactionHash=record.transaction_hash,
                                            eventIndex=log.index, field="proposer")
                if proposer_id:
                    resolved.add("proposer")
                    self.builder.o2o(proposal_id, "proposed_by", proposer_id)
                    self.builder.e2o(event, "participates_as_proposer", proposer_id)
                target = values.get("target")
                fallback_target = inputs.get("target")
                chosen_target = target if _has_value(target) else fallback_target
                target_address = _address(chosen_target)
                if target_address:
                    self.builder.object_attribute(proposal_id, "proposalTarget",
                                                  target_address, record.timestamp)
                    target_id = self._account(
                        target_address, when=record.timestamp,
                        transactionHash=record.transaction_hash,
                        eventIndex=log.index, field="target")
                    if target_id:
                        self.builder.o2o(proposal_id, "targets", target_id)
                        self.builder.e2o(event, "targets", target_id)
                    if _has_value(target):
                        resolved.add("target")
                    if (_has_value(target) and _has_value(fallback_target)
                            and _address(target) != _address(fallback_target)):
                        self.issues.add("proposal_target_mismatch",
                                        "Input e log differiscono; prevale ProposalCreated.",
                                        transactionHash=record.transaction_hash,
                                        eventIndex=log.index)

        elif log.name == "ContenthashChanged":
            ens_id = self._ens(values.get("node"))
            if ens_id:
                resolved.add("node")
                self.builder.e2o(event, "modifies", ens_id)
                self._remember(refs, "ENSRecord", ens_id)
                self._remember(affected, "ENSRecord", ens_id)
                self._remember(affected, "CallENSRecord", ens_id)
                if _has_value(values.get("hash")):
                    self.builder.object_attribute(ens_id, "ensContenthash",
                                                  values["hash"], record.timestamp)
                    resolved.add("hash")

        elif log.name == "Delegated":
            delegation_id = self.builder.object(
                f"deleg:{record.transaction_hash}:{log.index}", "Delegation")
            self.builder.object_attribute(delegation_id, "delegationStartedAt",
                                          record.timestamp, record.timestamp)
            self.builder.object_attribute(delegation_id, "delegationStatus",
                                          "ACTIVE", record.timestamp)
            self.builder.e2o(event, "starts", delegation_id)
            self._remember(refs, "Delegation", delegation_id)
            account_id = self._account(values.get("account"),
                                       when=record.timestamp,
                                       transactionHash=record.transaction_hash,
                                       eventIndex=log.index, field="account")
            delegate_id = self._account(values.get("to"),
                                        when=record.timestamp,
                                        transactionHash=record.transaction_hash,
                                        eventIndex=log.index, field="to")
            if account_id:
                resolved.add("account")
                self.builder.o2o(delegation_id, "delegated_by", account_id)
                self.builder.e2o(event, "participates_as_account", account_id)
            if delegate_id:
                resolved.add("to")
                self.builder.o2o(delegation_id, "delegated_to", delegate_id)
                self.builder.e2o(event, "participates_as_to", delegate_id)
            if account_id and delegate_id:
                self.open_delegations[(account_id, delegate_id)].append(delegation_id)

        elif log.name == "InstanceStateUpdated":
            address = _address(values.get("instance"))
            if address:
                instance_id = self.builder.object(f"instance:{address}",
                                                  "TornadoInstance")
                resolved.add("instance")
                self.builder.e2o(event, "modifies", instance_id)
                self._remember(refs, "TornadoInstance", instance_id)
                self._remember(affected, "TornadoInstance", instance_id)
                if _has_value(values.get("state")):
                    self.builder.object_attribute(instance_id, "instanceState",
                                                  _uint(values["state"]),
                                                  record.timestamp)
                    resolved.add("state")

        elif log.name == "ProposalExecuted":
            proposal_id = self._proposal(values.get("proposalId"))
            if proposal_id:
                resolved.add("proposalId")
                self.builder.object_attribute(proposal_id, "proposalExecutedAt",
                                              record.timestamp, record.timestamp)
                self.builder.object_attribute(proposal_id, "proposalStatus",
                                              "EXECUTED", record.timestamp)
                self.builder.e2o(event, "updates_or_references", proposal_id)
                self.builder.e2o(event, "executed", proposal_id)
                self._remember(refs, "Proposal", proposal_id)

        elif log.name == "NewOwner":
            ens_id = self._ens(values.get("node"))
            if ens_id:
                resolved.add("node")
                self.builder.e2o(event, "updates_child_of", ens_id)
                self._remember(refs, "ENSRecord", ens_id)
            owner_id = self._account(values.get("owner"),
                                     when=record.timestamp,
                                     transactionHash=record.transaction_hash,
                                     eventIndex=log.index, field="owner")
            if owner_id:
                resolved.add("owner")
                self.builder.e2o(event, "mentions_owner", owner_id)

        elif log.name == "NewResolver":
            ens_id = self._ens(values.get("node"))
            if ens_id:
                resolved.add("node")
                self.builder.e2o(event, "modifies", ens_id)
                self._remember(refs, "ENSRecord", ens_id)
                self._remember(affected, "ENSRecord", ens_id)
                resolver = _address(values.get("resolver"))
                if resolver:
                    self.builder.object_attribute(ens_id, "ensResolver", resolver,
                                                  record.timestamp)
                    resolved.add("resolver")

        elif log.name == "Undelegated":
            account_id = self._account(values.get("account"),
                                       when=record.timestamp,
                                       transactionHash=record.transaction_hash,
                                       eventIndex=log.index, field="account")
            previous_id = self._account(values.get("from"),
                                        when=record.timestamp,
                                        transactionHash=record.transaction_hash,
                                        eventIndex=log.index, field="from")
            if account_id:
                resolved.add("account")
                self.builder.e2o(event, "participates_as_account", account_id)
            if previous_id:
                resolved.add("from")
                self.builder.e2o(event, "participates_as_from", previous_id)
            key = (account_id, previous_id) if account_id and previous_id else None
            if key and self.open_delegations.get(key):
                matched_delegation = self.open_delegations[key].pop()
                self.builder.object_attribute(matched_delegation,
                                              "delegationEndedAt",
                                              record.timestamp, record.timestamp)
                self.builder.object_attribute(matched_delegation,
                                              "delegationStatus", "REVOKED",
                                              record.timestamp)
                self.builder.e2o(event, "ends", matched_delegation)
                self._remember(refs, "Delegation", matched_delegation)
            else:
                self.issues.add("orphan_undelegated",
                                "Undelegated senza apertura compatibile nel periodo.",
                                transactionHash=record.transaction_hash,
                                eventIndex=log.index, account=values.get("account"),
                                fromAddress=values.get("from"))

        elif log.name == "RateChanged":
            address = _address(values.get("instance"))
            if address:
                instance_id = self.builder.object(f"instance:{address}",
                                                  "TornadoInstance")
                resolved.add("instance")
                self.builder.e2o(event, "modifies", instance_id)
                self._remember(refs, "TornadoInstance", instance_id)
                if _has_value(values.get("value")):
                    self.builder.object_attribute(instance_id, "instanceRate",
                                                  _uint(values["value"]),
                                                  record.timestamp)
                    resolved.add("value")

        elif log.name in {"CreateStream", "CancelStream"}:
            emitter = _address(log.event_from)
            stream_key = _component(values.get("streamId"))
            stream_id: str | None = None
            if emitter and stream_key is not None:
                stream_id = self.builder.object(
                    f"stream:{emitter}:{stream_key}", "Stream")
                resolved.add("streamId")
                self.builder.e2o(event,
                                 "creates" if log.name == "CreateStream" else "cancels",
                                 stream_id)
                self._remember(refs, "Stream", stream_id)
                if log.name == "CreateStream":
                    self._remember(affected, "Stream", stream_id)
                    self.builder.object_attribute(
                        stream_id, "streamStatus", "CREATED", record.timestamp)
                else:
                    self.builder.object_attribute(
                        stream_id, "streamStatus", "CANCELLED", record.timestamp)
            else:
                self.issues.add("unresolved_stream_id",
                                "eventFrom/streamId mancante; Stream non creato.",
                                transactionHash=record.transaction_hash,
                                eventIndex=log.index)
            for field_name, event_qualifier, object_qualifier in (
                ("sender", "participates_as_sender", "sent_by"),
                ("recipient", "participates_as_recipient", "received_by"),
            ):
                account_id = self._account(values.get(field_name),
                                           when=record.timestamp,
                                           transactionHash=record.transaction_hash,
                                           eventIndex=log.index, field=field_name)
                if account_id:
                    resolved.add(field_name)
                    self.builder.e2o(event, event_qualifier, account_id)
                    if stream_id:
                        self.builder.o2o(stream_id, object_qualifier, account_id)
            if stream_id:
                for field_name, attribute_name, converter in (
                    ("deposit", "streamDeposit", _uint),
                    ("tokenAddress", "streamTokenAddress", _address),
                    ("startTime", "streamStartTime", _uint),
                    ("stopTime", "streamStopTime", _uint),
                    ("senderBalance", "streamSenderBalanceOnCancel", _uint),
                    ("recipientBalance", "streamRecipientBalanceOnCancel", _uint),
                ):
                    if _has_value(values.get(field_name)):
                        converted = converter(values[field_name])
                        if converted is not None:
                            self.builder.object_attribute(stream_id, attribute_name,
                                                          converted, record.timestamp)
                            resolved.add(field_name)

        elif log.name == "AddrChanged":
            ens_id = self._ens(values.get("node"))
            if ens_id:
                resolved.add("node")
                self.builder.e2o(event, "modifies", ens_id)
                self._remember(refs, "ENSRecord", ens_id)
                self._remember(affected, "ENSRecord", ens_id)
                address = _address(values.get("a"))
                if address:
                    self.builder.object_attribute(ens_id, "ensAddressDefault",
                                                  address, record.timestamp)
                    resolved.add("a")

        elif log.name == "AddressChanged":
            ens_id = self._ens(values.get("node"))
            if ens_id:
                resolved.add("node")
                self.builder.e2o(event, "modifies", ens_id)
                self._remember(refs, "ENSRecord", ens_id)
                self._remember(affected, "ENSRecord", ens_id)
                coin_type = _component(values.get("coinType"))
                new_address = values.get("newAddress")
                if coin_type is not None and _has_value(new_address):
                    resolved.update({"coinType", "newAddress"})
                    if coin_type == "60":
                        stored = _address(new_address) or _json_safe(new_address)
                        self.builder.object_attribute(
                            ens_id, "ensAddressDefault", stored,
                            record.timestamp)
                    else:
                        self.issues.add(
                            "non_default_ens_address_omitted",
                            "AddressChanged non Ethereum omesso dopo la rimozione della mappa per coinType.",
                            transactionHash=record.transaction_hash,
                            eventIndex=log.index, coinType=coin_type)

        elif log.name == "Unpaused":
            account_id = self._account(values.get("account"),
                                       when=record.timestamp,
                                       transactionHash=record.transaction_hash,
                                       eventIndex=log.index, field="account")
            if account_id:
                resolved.add("account")
                self.builder.e2o(event, "mentions_account", account_id)

        elif log.name == "OwnershipTransferred":
            for field_name, qualifier in (
                ("previousOwner", "mentions_previousOwner"),
                ("newOwner", "mentions_newOwner"),
            ):
                account_id = self._account(values.get(field_name),
                                           when=record.timestamp,
                                           transactionHash=record.transaction_hash,
                                           eventIndex=log.index, field=field_name)
                if account_id:
                    resolved.add(field_name)
                    self.builder.e2o(event, qualifier, account_id)

        elif log.name in {"Released", "RewardAdded", "Upgraded",
                          "UserRegistration"}:
            field_name, attribute_name, converter = {
                "Released": ("amount", "releasedAmount", _uint),
                "RewardAdded": ("reward", "rewardAddedAmount", _uint),
                "Upgraded": (
                    "implementation", "upgradedImplementation", _address),
                "UserRegistration": (
                    "userId", "registeredUserId", _uint),
            }[log.name]
            if _has_value(values.get(field_name)):
                converted = converter(values[field_name])
                if converted is None:
                    self.issues.add(
                        "invalid_derived_event_value",
                        "Valore log non convertibile nell'attributo Call previsto.",
                        transactionHash=record.transaction_hash,
                        eventIndex=log.index, eventName=log.name,
                        field=field_name, value=values.get(field_name))
                else:
                    derived_event_values[attribute_name].append(converted)
                    resolved.add(field_name)

        # NewAuction and NewUser intentionally have no object or Call-attribute
        # rule in the requested schema. UserRegistration is the authoritative
        # source for registeredUserId.
        return matched_delegation

    def _add_requested_event_attributes(
            self, record: PreparedRecord, event: dict[str, Any],
            inputs: dict[str, Any],
            approvals: list[ApprovalObservation],
            transfers: list[TransferObservation],
            derived_values: dict[str, list[str]]) -> None:
        function_name = record.function_name

        if function_name == "lock":
            for name, converter in (
                ("deadline", _uint), ("v", _uint),
                ("r", _component), ("s", _component),
            ):
                if name in inputs:
                    converted = converter(inputs[name])
                    if converted is not None:
                        self.builder.event_attribute(event, name, converted)

            transfer_amounts = [
                value for observation in transfers
                for value in observation.values
            ]
            self.builder.event_attribute(
                event, "transferAmount", _collapse_values(transfer_amounts))

            before_values: list[str] = []
            after_values: list[str] = []
            paired_approval_indexes: set[int] = set()
            for transfer in transfers:
                matching = [
                    approval for approval in approvals
                    if (approval.emitter is not None
                        and approval.emitter == transfer.emitter
                        and approval.owner is not None
                        and approval.owner == transfer.source)
                ]
                before = [item for item in matching
                          if item.index < transfer.index]
                after = [item for item in matching
                         if item.index > transfer.index]
                if before:
                    selected = max(before, key=lambda item: item.index)
                    before_values.extend(selected.values)
                    paired_approval_indexes.add(selected.index)
                if after:
                    selected = min(after, key=lambda item: item.index)
                    after_values.extend(selected.values)
                    paired_approval_indexes.add(selected.index)
            self.builder.event_attribute(
                event, "allowanceValueBeforeTransfer",
                _collapse_values(before_values))
            self.builder.event_attribute(
                event, "allowanceValueAfterTransfer",
                _collapse_values(after_values))
            unpaired = [
                item.index for item in approvals
                if item.index not in paired_approval_indexes
            ]
            if unpaired:
                self.issues.add(
                    "unpaired_lock_approval",
                    "Approval di lock non abbinabile al Transfer per token, owner e ordine.",
                    transactionHash=record.transaction_hash,
                    eventIndexes=unpaired)

        elif function_name == "lockWithApproval":
            allowance_values = [
                value for observation in approvals
                for value in observation.values
            ]
            transfer_amounts = [
                value for observation in transfers
                for value in observation.values
            ]
            self.builder.event_attribute(
                event, "allowanceValue", _collapse_values(allowance_values))
            self.builder.event_attribute(
                event, "transferAmount", _collapse_values(transfer_amounts))

        elif function_name == "unlock":
            transfer_amounts = [
                value for observation in transfers
                for value in observation.values
            ]
            self.builder.event_attribute(
                event, "transferAmount", _collapse_values(transfer_amounts))

        elif function_name == "castDelegatedVote":
            if "from" in inputs:
                self.builder.event_attribute(
                    event, "from", inputs["from"], allow_empty=True)

        elif function_name == "execute":
            for attribute_name in (
                "releasedAmount", "rewardAddedAmount",
                "upgradedImplementation", "registeredUserId",
            ):
                self.builder.event_attribute(
                    event, attribute_name,
                    _collapse_values(derived_values.get(attribute_name, [])))
            if approvals:
                self.issues.add(
                    "execute_allowance_values_omitted_by_schema",
                    "Approval osservati in execute ma allowanceValue non figura nella nuova lista attributi.",
                    transactionHash=record.transaction_hash,
                    values=[value for observation in approvals
                            for value in observation.values])

        elif function_name == "withdrawFromHelper" and "amount" in inputs:
            amount = _uint(inputs["amount"])
            if amount is not None:
                self.builder.event_attribute(event, "amount", amount)

        if approvals and function_name not in {
                "lock", "lockWithApproval", "execute"}:
            self.issues.add(
                "approval_values_on_unsupported_call",
                "Approval osservati su una Call senza attributi allowance richiesti.",
                transactionHash=record.transaction_hash,
                functionName=function_name)

        if derived_values and function_name != "execute":
            self.issues.add(
                "execute_log_values_on_unsupported_call",
                "Log con attributi execute osservati su un'altra Call; valori omessi.",
                transactionHash=record.transaction_hash,
                functionName=function_name,
                attributes=sorted(derived_values))

    def _process_record(self, record: PreparedRecord) -> None:
        function_name = record.function_name
        if function_name is None:
            # Blockchain logs are evidence attached to a decoded ROOT call.
            # Without a valid functionName there is no OCEL event to own them,
            # so the record cannot materialize objects or relationships.
            return

        inputs: dict[str, Any] = {}
        for name, value in record.inputs:
            inputs.setdefault(name, value)

        self._record_accounts = set()
        resolved_inputs: set[str] = set()
        sender_address = _address(record.sender)
        call_event = self.builder.event(
            f"call:{record.transaction_hash}", f"Call::{function_name}",
            record.timestamp, (
                ("blockNumber", record.block_number),
                ("sender", sender_address if sender_address else record.sender),
                ("gasUsed", record.gas_used),
                ("value", _uint(record.value)),
            ))
        if call_event is None:
            return

        sender_id = self._account(
            record.sender, when=record.timestamp,
            transactionHash=record.transaction_hash, field="sender")
        self.builder.e2o(call_event, "invoked_by", sender_id)

        mapped_roles = INPUT_ROLES.get(function_name, {})
        for name, _ in record.inputs:
            if name not in mapped_roles:
                self.issues.add(
                    "unmapped_input_field",
                    "Coppia function/input fuori mapping; non trasferita sulla Call.",
                    transactionHash=record.transaction_hash,
                    functionName=function_name, inputName=name)

        stake_account_value = (
            inputs.get("owner") if function_name == "lock"
            else record.sender if function_name in {"lockWithApproval", "unlock"}
            else None
        )
        stake_address = _address(stake_account_value)
        stake_candidate = f"stake:{stake_address}" if stake_address else None
        stake_existed_before_record = bool(
            stake_candidate and stake_candidate in self.builder.objects)

        refs: dict[str, list[str]] = defaultdict(list)
        affected: dict[str, list[str]] = defaultdict(list)
        approval_observations: list[ApprovalObservation] = []
        transfer_observations: list[TransferObservation] = []
        derived_event_values: dict[str, list[str]] = defaultdict(list)
        matched_closures: list[str] = []
        for log in record.logs:
            matched = self._process_log(
                record, log, call_event, inputs, refs, affected,
                approval_observations, transfer_observations,
                derived_event_values)
            if matched:
                matched_closures.append(matched)

        self._add_requested_event_attributes(
            record, call_event, inputs, approval_observations,
            transfer_observations, derived_event_values)

        if function_name in {"lock", "lockWithApproval", "unlock"}:
            stake_data = self._stake(
                stake_account_value, when=record.timestamp,
                transactionHash=record.transaction_hash,
                field="owner" if function_name == "lock" else "sender")
            if stake_data:
                stake_id, account_id = stake_data
                if function_name == "lock":
                    resolved_inputs.add("owner")
                    self.builder.e2o(call_event, "stakes_for", account_id)
                if stake_existed_before_record:
                    lifecycle_qualifier = "changes_position"
                elif function_name == "unlock":
                    lifecycle_qualifier = "references_preexisting_position"
                else:
                    lifecycle_qualifier = "creates_position"
                self.builder.e2o(
                    call_event, lifecycle_qualifier, stake_id)

        elif function_name == "delegate":
            delegate_id = self._account(inputs.get("to"),
                                        when=record.timestamp,
                                        transactionHash=record.transaction_hash,
                                        field="to")
            if delegate_id:
                resolved_inputs.add("to")
                self.builder.e2o(call_event, "delegates_to", delegate_id)
            for delegation_id in refs["Delegation"]:
                delegation = self.builder.objects[delegation_id]
                opened_here = any(
                    item["name"] == "delegationStartedAt"
                    and item["time"] == record.timestamp
                    for item in delegation["attributes"]
                )
                if opened_here:
                    self.builder.e2o(call_event, "opens", delegation_id)

        elif function_name == "undelegate":
            for delegation_id in matched_closures:
                self.builder.e2o(call_event, "ends", delegation_id)

        elif function_name == "castDelegatedVote":
            proposal_id = self._proposal(inputs.get("proposalId"))
            if proposal_id:
                resolved_inputs.add("proposalId")
                self.builder.e2o(call_event, "votes_on", proposal_id)
            for vote_id in refs["Vote"]:
                self.builder.e2o(call_event, "emits_vote", vote_id)

        elif function_name in {"propose", "proposeByDelegate"}:
            for proposal_id in refs["Proposal"]:
                self.builder.e2o(call_event, "creates", proposal_id)
                self.builder.e2o(call_event, "defines_target", proposal_id)
            if refs["Proposal"]:
                if _has_value(inputs.get("description")):
                    resolved_inputs.add("description")
                if _has_value(inputs.get("target")):
                    resolved_inputs.add("target")
            if function_name == "proposeByDelegate":
                proposed_for = self._account(
                    inputs.get("from"), when=record.timestamp,
                    transactionHash=record.transaction_hash,
                    field="from")
                if proposed_for:
                    resolved_inputs.add("from")
                    self.builder.e2o(call_event, "proposed_for", proposed_for)

        elif function_name == "execute":
            proposal_id = self._proposal(inputs.get("proposalId"))
            if proposal_id:
                resolved_inputs.add("proposalId")
                self.builder.e2o(call_event, "requests_execution_of", proposal_id)
                for object_type, o2o_qualifier in (
                    ("Stream", "creates_stream"),
                    ("TornadoInstance", "updates_instance"),
                ):
                    for object_id in affected[object_type]:
                        self.builder.e2o(call_event, "affects", object_id)
                        self.builder.o2o(proposal_id, o2o_qualifier, object_id)
                for ens_id in affected["CallENSRecord"]:
                    self.builder.e2o(call_event, "affects", ens_id)
                for ens_id in affected["ENSRecord"]:
                    self.builder.o2o(proposal_id, "updates_ens_record", ens_id)

        # Optional observed delta: an allowed ROOT log for the same position is
        # the only evidence used to consider the operation successful.
        if function_name in {"lock", "lockWithApproval", "unlock"}:
            stake_data = self._stake(stake_account_value,
                                     when=record.timestamp,
                                     transactionHash=record.transaction_hash,
                                     field="stakingAccount")
            amount = inputs.get("amount")
            if stake_data and _has_value(amount):
                stake_id = stake_data[0]
                if stake_id in refs["StakingPosition"]:
                    try:
                        delta = Decimal(str(amount))
                    except InvalidOperation:
                        self.issues.add("invalid_staking_amount",
                                        "Importo staking non numerico; delta non aggiornato.",
                                        transactionHash=record.transaction_hash,
                                        amount=amount)
                    else:
                        self.staking_deltas[stake_id] += (
                            -delta if function_name == "unlock" else delta)
                        self.builder.object_attribute(
                            stake_id, "stakingNetDeltaObserved",
                            str(self.staking_deltas[stake_id]), record.timestamp)
                else:
                    self.issues.add("staking_delta_not_verifiable",
                                    "Successo non verificabile dai dati ROOT ammessi; delta omesso.",
                                    transactionHash=record.transaction_hash,
                                    functionName=function_name)

        for name, _ in record.inputs:
            role = INPUT_ROLES.get(function_name, {}).get(name)
            if role in {"object", "relation"} and name not in resolved_inputs:
                self.issues.add(
                    "unresolved_input_destination",
                    "Destinazione oggetto/relazione non risolvibile; input omesso dalla Call.",
                    transactionHash=record.transaction_hash,
                    functionName=function_name, inputName=name)

        # Every Account created or observed in this ROOT operation must be
        # directly reachable from its Call event. Specific qualifiers above
        # take precedence; the generic qualifier only fills uncovered roles.
        referenced_accounts = {
            relation["objectId"] for relation in call_event["relationships"]
            if (self.builder.objects.get(relation["objectId"], {})
                .get("type") == "Account")
        }
        for account_id in sorted(self._record_accounts - referenced_accounts):
            self.builder.e2o(call_event, "involves_account", account_id)

    def convert(self, raw_log: Any) -> tuple[dict[str, Any], dict[str, Any]]:
        for record in self._prepare(raw_log):
            self._process_record(record)
        ocel = self.builder.finalize()
        validation = _validate_ocel(
            ocel, set(self.input_counts), set(self.log_field_counts))
        for name, check in validation.items():
            if not check["passed"]:
                self.issues.add("validation_failed",
                                "Controllo finale OCEL non superato.",
                                severity="error", check=name,
                                details=check.get("details"))

        object_counts = Counter(item["type"] for item in ocel["objects"])
        event_counts = Counter(item["type"] for item in ocel["events"])
        report = {
            "mapping": {
                "objectTypes": list(OBJECT_TYPES),
                "callEventTypes": list(CALL_EVENT_TYPES),
                "eventPolicy": "functionName_only",
                "blockchainLogNamesUsedAsSources": list(LOG_NAMES),
                "blockchainLogsMaterializedAsEvents": False,
                "rootFieldsRead": list(ROOT_FIELDS),
                "expectedInputPairs": len(EXPECTED_INPUT_PAIRS),
                "expectedNamedLogFields": len(EXPECTED_LOG_FIELDS),
            },
            "summary": {
                "sourceRecords": self.source_records,
                "materializedEvents": len(ocel["events"]),
                "callEvents": sum(count for name, count in event_counts.items()
                                  if name.startswith("Call::")),
                "sourceBlockchainLogs": sum(self.log_counts.values()),
                "objects": len(ocel["objects"]),
                "objectsByType": {name: object_counts.get(name, 0)
                                  for name in OBJECT_TYPES},
                "eventsByType": {name: event_counts.get(name, 0)
                                 for name in EVENT_TYPES},
                "eventToObjectRelationships": sum(
                    len(item["relationships"]) for item in ocel["events"]),
                "objectToObjectRelationships": sum(
                    len(item["relationships"]) for item in ocel["objects"]),
                "objectlessCallEvents": sum(
                    1 for item in ocel["events"]
                    if item["type"].startswith("Call::")
                    and not item["relationships"]),
            },
            "coverage": {
                "observedInputPairs": len(self.input_counts),
                "observedNamedLogFields": len(self.log_field_counts),
                "missingExpectedInputPairs": sorted(
                    [list(pair) for pair in EXPECTED_INPUT_PAIRS - set(self.input_counts)]),
                "unexpectedInputPairs": sorted(
                    [list(pair) for pair in set(self.input_counts) - EXPECTED_INPUT_PAIRS]),
                "missingExpectedLogFields": sorted(
                    [list(pair) for pair in EXPECTED_LOG_FIELDS - set(self.log_field_counts)]),
                "unexpectedLogFields": sorted(
                    [list(pair) for pair in set(self.log_field_counts) - EXPECTED_LOG_FIELDS]),
            },
            "validation": validation,
            "issues": self.issues.as_list(),
            "limitations": [
                "Il ROOT non ha un flag uniforme di successo: stakingNetDeltaObserved cambia solo con RewardUpdateSuccessful per la stessa posizione nello stesso record.",
                "I legami Proposal verso Stream, TornadoInstance ed ENSRecord derivati da execute sono co-occorrenze ROOT a confidenza media, non causalità on-chain certa.",
                "Gli allowance before/after di lock derivano da Approval abbinati al Transfer per token emittente, owner/from e ordine dei log; senza Transfer non viene usato l'input amount come fallback.",
                "allowanceValue di lockWithApproval conserva l'Approval osservato dopo il Transfer; la nuova lista attributi non include allowanceValue su execute e i relativi Approval sono segnalati ma non materializzati.",
                "Solo functionName genera eventi OCEL; i log blockchain ROOT sono usati esclusivamente come evidenza per oggetti, attributi e relazioni della Call.",
                "creates_position indica il primo lock/lockWithApproval osservato nel periodo; senza un flag ROOT uniforme non prova da solo il successo on-chain.",
                "references_preexisting_position indica che il primo evento osservato è un unlock e che la creazione della posizione precede il periodo disponibile.",
                "uint256 e valori compositi sono stringhe OCEL per evitare arrotondamenti; cifre già perse nel sorgente non sono ricostruite.",
                "Aggiornamenti omonimi allo stesso timestamp conservano l'ordine deterministico dell'array OCEL.",
            ],
        }
        return ocel, report


def _value_matches(value: Any, ocel_type: str) -> bool:
    if ocel_type == "string":
        return isinstance(value, str)
    if ocel_type == "boolean":
        return isinstance(value, bool)
    if ocel_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if ocel_type == "float":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if ocel_type == "time":
        return isinstance(value, str) and _timestamp(value) is not None
    return False


def _validate_ocel(ocel: dict[str, Any],
                   observed_inputs: set[tuple[str, str]],
                   observed_log_fields: set[tuple[str, str]],
                   ) -> OrderedDict[str, dict[str, Any]]:
    object_type_names = [item["name"] for item in ocel["objectTypes"]]
    event_type_names = [item["name"] for item in ocel["eventTypes"]]
    object_ids = [item["id"] for item in ocel["objects"]]
    event_ids = [item["id"] for item in ocel["events"]]
    object_id_set = set(object_ids)
    object_schema = {
        item["name"]: {attribute["name"]: attribute["type"]
                       for attribute in item["attributes"]}
        for item in ocel["objectTypes"]
    }
    event_schema = {
        item["name"]: {attribute["name"]: attribute["type"]
                       for attribute in item["attributes"]}
        for item in ocel["eventTypes"]
    }
    all_object_attribute_names = [
        attribute["name"] for item in ocel["objectTypes"]
        for attribute in item["attributes"]
    ]
    dangling_e2o = [
        (event["id"], relation["objectId"])
        for event in ocel["events"] for relation in event["relationships"]
        if relation["objectId"] not in object_id_set
    ]
    dangling_o2o = [
        (obj["id"], relation["objectId"])
        for obj in ocel["objects"] for relation in obj["relationships"]
        if relation["objectId"] not in object_id_set
    ]
    invalid_objects: list[tuple[str, str]] = []
    for obj in ocel["objects"]:
        schema = object_schema.get(obj["type"], {})
        for attribute in obj["attributes"]:
            kind = schema.get(attribute["name"])
            if (kind is None or _timestamp(attribute["time"]) is None
                    or not _value_matches(attribute["value"], kind)):
                invalid_objects.append((obj["id"], attribute["name"]))
    invalid_events: list[tuple[str, str]] = []
    for event in ocel["events"]:
        schema = event_schema.get(event["type"], {})
        seen: set[str] = set()
        if _timestamp(event["time"]) is None:
            invalid_events.append((event["id"], "<time>"))
        for attribute in event["attributes"]:
            kind = schema.get(attribute["name"])
            if (attribute["name"] in seen or kind is None
                    or not _value_matches(attribute["value"], kind)):
                invalid_events.append((event["id"], attribute["name"]))
            seen.add(attribute["name"])
    calls_without_invoker = [
        event["id"] for event in ocel["events"]
        if event["type"].startswith("Call::")
        and not any(relation["qualifier"] == "invoked_by"
                    for relation in event["relationships"])
    ]
    times = [datetime.fromisoformat(event["time"].replace("Z", "+00:00"))
             for event in ocel["events"]]
    expected_object_attribute_count = sum(
        len(attributes) for attributes in OBJECT_ATTRIBUTE_SCHEMA.values())
    non_call_events = [
        event["id"] for event in ocel["events"]
        if not event["type"].startswith("Call::")
    ]
    expected_base_event_attributes = {
        name for name, _ in BASE_EVENT_ATTRIBUTE_SCHEMA
    }
    requested_event_schema = {
        event_type: dict(attributes)
        for event_type, attributes in EVENT_ATTRIBUTE_SCHEMA.items()
    }
    event_schema_mismatches = [
        {
            "eventType": event_type,
            "actual": event_schema.get(event_type),
            "expected": requested_event_schema[event_type],
        }
        for event_type in EVENT_TYPES
        if event_schema.get(event_type) != requested_event_schema[event_type]
    ]
    invalid_allowed_event_attributes: list[dict[str, Any]] = []
    invalid_allowance_values: list[dict[str, Any]] = []
    for event in ocel["events"]:
        attribute_names = {
            attribute["name"] for attribute in event["attributes"]
        }
        allowed_names = set(requested_event_schema[event["type"]])
        if (not expected_base_event_attributes.issubset(attribute_names)
                or not attribute_names.issubset(allowed_names)):
            invalid_allowed_event_attributes.append({
                "eventId": event["id"],
                "eventType": event["type"],
                "attributes": sorted(attribute_names),
            })
        for attribute in event["attributes"]:
            if attribute["name"] not in {
                    "allowanceValue", "allowanceValueBeforeTransfer",
                    "allowanceValueAfterTransfer"}:
                continue
            value = attribute["value"]
            valid_payload = isinstance(value, str) and bool(value)
            if valid_payload and value.startswith("["):
                try:
                    parsed_values = json.loads(value)
                except json.JSONDecodeError:
                    valid_payload = False
                else:
                    valid_payload = (
                        isinstance(parsed_values, list)
                        and bool(parsed_values)
                        and all(isinstance(item, str) for item in parsed_values)
                    )
            if attribute["name"] not in allowed_names or not valid_payload:
                invalid_allowance_values.append({
                    "eventId": event["id"],
                    "eventType": event["type"],
                    "value": value,
                })

    status_specs = {
        "Proposal": (
            "proposalStatus",
            {
                (), ("CREATED",), ("VOTED",), ("EXECUTED",),
                ("CREATED", "VOTED"), ("CREATED", "EXECUTED"),
                ("VOTED", "EXECUTED"),
                ("CREATED", "VOTED", "EXECUTED"),
            },
        ),
        "Delegation": (
            "delegationStatus",
            {("ACTIVE",), ("ACTIVE", "REVOKED")},
        ),
        "Stream": (
            "streamStatus",
            {("CREATED",), ("CREATED", "CANCELLED")},
        ),
    }
    invalid_status_histories: list[dict[str, Any]] = []
    for obj in ocel["objects"]:
        spec = status_specs.get(obj["type"])
        if spec is None:
            continue
        attribute_name, valid_sequences = spec
        history = [
            attribute for attribute in obj["attributes"]
            if attribute["name"] == attribute_name
        ]
        sequence = tuple(attribute["value"] for attribute in history)
        parsed_times = [
            _timestamp(attribute["time"])[1] for attribute in history
        ]
        if (sequence not in valid_sequences
                or parsed_times != sorted(parsed_times)):
            invalid_status_histories.append({
                "objectId": obj["id"],
                "objectType": obj["type"],
                "history": history,
            })
    proposal_by_vote: dict[str, str] = {}
    for obj in ocel["objects"]:
        if obj["type"] != "Vote":
            continue
        proposal_targets = [
            relation["objectId"] for relation in obj["relationships"]
            if relation["qualifier"] == "for_proposal"
        ]
        if len(proposal_targets) == 1:
            proposal_by_vote[obj["id"]] = proposal_targets[0]
    first_vote_time_by_proposal: dict[str, str] = {}
    for event in ocel["events"]:
        for relation in event["relationships"]:
            if relation["qualifier"] != "records_vote":
                continue
            proposal_id = proposal_by_vote.get(relation["objectId"])
            if proposal_id is None:
                continue
            current_time = first_vote_time_by_proposal.get(proposal_id)
            if current_time is None or event["time"] < current_time:
                first_vote_time_by_proposal[proposal_id] = event["time"]
    invalid_proposal_voted_statuses: list[dict[str, Any]] = []
    for obj in ocel["objects"]:
        if obj["type"] != "Proposal":
            continue
        voted_updates = [
            attribute for attribute in obj["attributes"]
            if (attribute["name"] == "proposalStatus"
                and attribute["value"] == "VOTED")
        ]
        expected_time = first_vote_time_by_proposal.get(obj["id"])
        if ((expected_time is None and voted_updates)
                or (expected_time is not None
                    and (len(voted_updates) != 1
                         or voted_updates[0]["time"] != expected_time))):
            invalid_proposal_voted_statuses.append({
                "proposalId": obj["id"],
                "expectedFirstVoteTime": expected_time,
                "votedUpdates": voted_updates,
            })
    account_objects = [
        obj for obj in ocel["objects"] if obj["type"] == "Account"
    ]
    invalid_account_attributes: list[dict[str, Any]] = []
    for account in account_objects:
        attributes = [
            attribute for attribute in account["attributes"]
            if attribute["name"] == "accountAddress"
        ]
        expected_address = account["id"].removeprefix("account:")
        if (len(attributes) != 1
                or attributes[0]["value"] != expected_address):
            invalid_account_attributes.append({
                "objectId": account["id"],
                "accountAddressValues": [
                    attribute["value"] for attribute in attributes
                ],
            })
    event_referenced_ids = {
        relation["objectId"] for event in ocel["events"]
        for relation in event["relationships"]
    }
    removed_object_types = {"ProposalAction", "TokenAllowance"}
    removed_objects = [
        {"objectId": obj["id"], "objectType": obj["type"]}
        for obj in ocel["objects"] if obj["type"] in removed_object_types
    ]
    removed_qualifiers = {
        "has_action", "changes_allowance", "modifies_allowance",
        "granted_by", "granted_to",
    }
    removed_relationships = [
        {
            "sourceId": event["id"],
            "sourceKind": "event",
            "qualifier": relation["qualifier"],
            "targetId": relation["objectId"],
        }
        for event in ocel["events"] for relation in event["relationships"]
        if relation["qualifier"] in removed_qualifiers
    ] + [
        {
            "sourceId": obj["id"],
            "sourceKind": "object",
            "qualifier": relation["qualifier"],
            "targetId": relation["objectId"],
        }
        for obj in ocel["objects"] for relation in obj["relationships"]
        if relation["qualifier"] in removed_qualifiers
    ]
    object_type_by_id = {obj["id"]: obj["type"] for obj in ocel["objects"]}
    invalid_proposal_targets = [
        {"proposalId": obj["id"], "targetId": relation["objectId"]}
        for obj in ocel["objects"] if obj["type"] == "Proposal"
        for relation in obj["relationships"]
        if (relation["qualifier"] == "targets"
            and object_type_by_id.get(relation["objectId"]) != "Account")
    ]
    earliest_object_history: dict[str, datetime] = {}
    for obj in ocel["objects"]:
        attribute_times = [
            parsed[1] for attribute in obj["attributes"]
            if (parsed := _timestamp(attribute["time"])) is not None
        ]
        if attribute_times:
            earliest_object_history[obj["id"]] = min(attribute_times)
    temporal_object_violations: list[dict[str, Any]] = []
    event_spans_by_object: dict[str, tuple[datetime, datetime]] = {}
    for event in ocel["events"]:
        parsed_event_time = _timestamp(event["time"])
        if parsed_event_time is None:
            continue
        event_time = parsed_event_time[1]
        for relation in event["relationships"]:
            current_span = event_spans_by_object.get(relation["objectId"])
            if current_span is None:
                event_spans_by_object[relation["objectId"]] = (
                    event_time, event_time)
            else:
                event_spans_by_object[relation["objectId"]] = (
                    min(current_span[0], event_time),
                    max(current_span[1], event_time),
                )
            history_start = earliest_object_history.get(relation["objectId"])
            if history_start is not None and event_time < history_start:
                temporal_object_violations.append({
                    "eventId": event["id"],
                    "eventTime": event["time"],
                    "objectId": relation["objectId"],
                    "qualifier": relation["qualifier"],
                    "historyStartsAt": history_start.isoformat().replace(
                        "+00:00", "Z"),
                })
    attribute_out_of_event_span: list[dict[str, Any]] = []
    for obj in ocel["objects"]:
        event_span = event_spans_by_object.get(obj["id"])
        if event_span is None:
            continue
        for attribute in obj["attributes"]:
            parsed_attribute_time = _timestamp(attribute["time"])
            if parsed_attribute_time is None:
                continue
            attribute_time = parsed_attribute_time[1]
            if attribute_time < event_span[0] or attribute_time > event_span[1]:
                attribute_out_of_event_span.append({
                    "objectId": obj["id"],
                    "attribute": attribute["name"],
                    "attributeTime": attribute["time"],
                    "firstEventTime": event_span[0].isoformat().replace(
                        "+00:00", "Z"),
                    "lastEventTime": event_span[1].isoformat().replace(
                        "+00:00", "Z"),
                })
    unreferenced_accounts = [
        account["id"] for account in account_objects
        if account["id"] not in event_referenced_ids
    ]
    staking_ids = {
        obj["id"] for obj in ocel["objects"]
        if obj["type"] == "StakingPosition"
    }
    first_staking_reference: dict[str, dict[str, Any]] = {}
    for event in ocel["events"]:
        qualifiers_by_object: dict[str, set[str]] = defaultdict(set)
        for relation in event["relationships"]:
            if relation["objectId"] in staking_ids:
                qualifiers_by_object[relation["objectId"]].add(
                    relation["qualifier"])
        for object_id, qualifiers in qualifiers_by_object.items():
            first_staking_reference.setdefault(object_id, {
                "eventId": event["id"],
                "time": event["time"],
                "qualifiers": sorted(qualifiers),
            })
    valid_staking_starts = {
        "creates_position", "references_preexisting_position",
    }
    invalid_staking_starts = [
        {
            "objectId": object_id,
            "firstReference": first_staking_reference.get(object_id),
        }
        for object_id in sorted(staking_ids)
        if (object_id not in first_staking_reference
            or not valid_staking_starts.intersection(
                first_staking_reference[object_id]["qualifiers"]))
    ]

    return OrderedDict((
        ("exact_object_types", {
            "passed": object_type_names == list(OBJECT_TYPES),
            "details": object_type_names,
        }),
        ("exact_event_types", {
            "passed": event_type_names == list(EVENT_TYPES),
            "details": event_type_names,
        }),
        ("exact_event_attribute_schemas", {
            "passed": not event_schema_mismatches,
            "details": event_schema_mismatches[:10],
        }),
        ("no_transaction_object_type", {
            "passed": "Transaction" not in object_type_names, "details": None,
        }),
        ("object_attribute_names_globally_unique", {
            "passed": (len(all_object_attribute_names)
                       == len(set(all_object_attribute_names))
                       == expected_object_attribute_count),
            "details": {"declared": len(all_object_attribute_names),
                        "unique": len(set(all_object_attribute_names)),
                        "expected": expected_object_attribute_count},
        }),
        ("unique_object_ids", {
            "passed": len(object_ids) == len(set(object_ids)),
            "details": {"count": len(object_ids)},
        }),
        ("unique_event_ids", {
            "passed": len(event_ids) == len(set(event_ids)),
            "details": {"count": len(event_ids)},
        }),
        ("all_relationship_targets_exist", {
            "passed": not dangling_e2o and not dangling_o2o,
            "details": {"danglingE2O": dangling_e2o[:10],
                        "danglingO2O": dangling_o2o[:10]},
        }),
        ("object_attributes_match_schema", {
            "passed": not invalid_objects, "details": invalid_objects[:10],
        }),
        ("event_attributes_match_schema", {
            "passed": not invalid_events, "details": invalid_events[:10],
        }),
        ("all_call_events_have_invoked_by", {
            "passed": not calls_without_invoker,
            "details": calls_without_invoker[:10],
        }),
        ("only_function_name_events_materialized", {
            "passed": not non_call_events,
            "details": non_call_events[:10],
        }),
        ("call_events_have_only_allowed_attributes", {
            "passed": not invalid_allowed_event_attributes,
            "details": invalid_allowed_event_attributes[:10],
        }),
        ("allowance_value_only_on_supported_calls", {
            "passed": not invalid_allowance_values,
            "details": invalid_allowance_values[:10],
        }),
        ("object_status_histories_follow_lifecycle", {
            "passed": not invalid_status_histories,
            "details": invalid_status_histories[:10],
        }),
        ("proposal_voted_status_matches_first_observed_vote", {
            "passed": not invalid_proposal_voted_statuses,
            "details": invalid_proposal_voted_statuses[:10],
        }),
        ("removed_object_types_absent", {
            "passed": not removed_objects,
            "details": removed_objects[:10],
        }),
        ("removed_relationships_absent", {
            "passed": not removed_relationships,
            "details": removed_relationships[:10],
        }),
        ("proposal_targets_are_accounts", {
            "passed": not invalid_proposal_targets,
            "details": invalid_proposal_targets[:10],
        }),
        ("all_accounts_have_one_address_attribute", {
            "passed": not invalid_account_attributes,
            "details": invalid_account_attributes[:10],
        }),
        ("all_accounts_are_referenced_by_events", {
            "passed": not unreferenced_accounts,
            "details": unreferenced_accounts[:10],
        }),
        ("no_event_references_object_before_history", {
            "passed": not temporal_object_violations,
            "details": {
                "count": len(temporal_object_violations),
                "samples": temporal_object_violations[:10],
            },
        }),
        ("object_attribute_changes_within_event_span", {
            "passed": not attribute_out_of_event_span,
            "details": {
                "count": len(attribute_out_of_event_span),
                "samples": attribute_out_of_event_span[:10],
            },
        }),
        ("staking_first_reference_has_lifecycle_start", {
            "passed": not invalid_staking_starts,
            "details": invalid_staking_starts[:10],
        }),
        ("input_mapping_coverage", {
            "passed": observed_inputs == set(EXPECTED_INPUT_PAIRS),
            "details": {"observed": len(observed_inputs),
                        "expected": len(EXPECTED_INPUT_PAIRS)},
        }),
        ("log_mapping_coverage", {
            "passed": observed_log_fields == set(EXPECTED_LOG_FIELDS),
            "details": {"observed": len(observed_log_fields),
                        "expected": len(EXPECTED_LOG_FIELDS)},
        }),
        ("no_unidentified_event_types", {
            "passed": (all(name in EVENT_TYPES for name in event_type_names)
                       and all(event["type"] in EVENT_TYPES
                               for event in ocel["events"])),
            "details": None,
        }),
        ("events_time_ordered", {
            "passed": times == sorted(times), "details": None,
        }),
    ))


def convert_to_ocel2_with_report(raw_log: Any
                                 ) -> tuple[dict[str, Any], dict[str, Any]]:
    """Convert ROOT-only records and return the OCEL document plus its report."""
    return TornadoConverter().convert(raw_log)


def convert_to_ocel2(raw_log: Any) -> dict[str, Any]:
    """Compatibility API returning only the OCEL document."""
    return convert_to_ocel2_with_report(raw_log)[0]


def _load_source(path: Path) -> tuple[Any, str]:
    source_bytes = path.read_bytes()
    raw_log = json.loads(source_bytes.decode("utf-8"), parse_float=Decimal)
    return raw_log, hashlib.sha256(source_bytes).hexdigest()


def main() -> int:
    script_directory = Path(__file__).resolve().parent
    repository_directory = script_directory.parent
    parser = argparse.ArgumentParser(
        description=(
            "Converte il dataset ROOT di Tornado Cash in JSON OCEL 2.0 "
            "secondo il mapping Excel aggiornato."
        ))
    parser.add_argument("--input", type=Path,
                        default=repository_directory / SOURCE_FILE,
                        help="Dataset ROOT JSON (default: copia senza tracce annidate).")
    parser.add_argument("--output", type=Path,
                        default=script_directory / OUTPUT_FILE,
                        help="Percorso del JSON OCEL 2.0.")
    parser.add_argument("--report", type=Path,
                        default=script_directory / REPORT_FILE,
                        help="Report di copertura, anomalie e validazione.")
    args = parser.parse_args()

    raw_log, source_hash = _load_source(args.input)
    ocel, report = convert_to_ocel2_with_report(raw_log)
    report["source"] = {
        "path": str(args.input.resolve()), "sha256": source_hash,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(ocel, handle, ensure_ascii=False, indent=2, allow_nan=False)
        handle.write("\n")
    with args.report.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2, allow_nan=False)
        handle.write("\n")

    passed = all(check["passed"] for check in report["validation"].values())
    print("Conversione completata: "
          f"{report['summary']['callEvents']} Call, "
          "0 Log OCEL, "
          f"{report['summary']['objects']} oggetti.")
    print(f"OCEL: {args.output}")
    print(f"Report: {args.report}")
    print(f"Validazione: {'OK' if passed else 'NON SUPERATA'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())




