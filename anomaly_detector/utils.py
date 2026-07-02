import json
from typing import Any

import pandas as pd
import torch
import torch.nn as nn
from torch.utils.data import Dataset


class Data(Dataset):
    def __init__(self, data: pd.DataFrame, tokenizer):
        self.df = data.copy()
        self.feature_columns = [col for col in self.df.columns if col != "label"]

        if "label" not in self.df.columns:
            self.df["label"] = "unknown"
        self.df["label"] = self.df["label"].fillna("unknown")

        label_categories = self.df["label"].astype("category")
        self.label_mapping = {
            label: i for i, label in enumerate(label_categories.cat.categories)
        }
        self.targets = self.df["label"].map(self.label_mapping).tolist()
        self.num_classes = len(self.label_mapping)
        self.tokenizer = tokenizer

    def __len__(self):
        return len(self.df)

    def __getitem__(self, idx):
        row_data = self.df.iloc[idx][self.feature_columns].fillna("").astype(str)
        sentence = " ".join(row_data.values)
        label = self.targets[idx]

        encoded_input = self.tokenizer(
            sentence,
            return_tensors="pt",
            max_length=self.tokenizer.model_max_length,
            truncation=True,
        )
        return (
            encoded_input["input_ids"].squeeze(0),
            encoded_input["attention_mask"].squeeze(0),
            torch.tensor(label, dtype=torch.long),
        )


def flatten_payload_sections(payload: dict[str, Any]) -> dict[str, Any]:
    flat_payload: dict[str, Any] = {}

    for section_name, section_value in payload.items():
        if not isinstance(section_value, dict):
            flat_payload[section_name] = _to_jsonable_text(section_value)
            continue

        for key, value in section_value.items():
            if key == "security" and isinstance(value, dict):
                for security_key, security_value in value.items():
                    flat_payload[f"{section_name}_security_{security_key}"] = _to_jsonable_text(
                        security_value
                    )
            else:
                flat_payload[f"{section_name}_{key}"] = _to_jsonable_text(value)

    return flat_payload


def normalize_edge_agent_payload(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "network": _extract_payload_section(payload, "network"),
        "arp": _extract_payload_section(payload, "arp", nested_key="arp"),
        "wifi": _extract_payload_section(payload, "wifi", nested_key="wifi"),
        "router": _extract_payload_section(payload, "router", nested_key="router"),
        "devices": _extract_payload_section(payload, "devices", nested_key="devices"),
        "source_metadata": _extract_top_level_dict(payload, "source_metadata"),
        "collector_health": _extract_top_level_dict(payload, "collector_health"),
        "telemetry_tampering_assessment": _extract_top_level_dict(
            payload,
            "telemetry_tampering_assessment",
        ),
    }


def build_feature_frame(payload: dict[str, Any]) -> pd.DataFrame:
    flattened = flatten_payload_sections(payload)
    flattened["label"] = "unknown"
    return pd.DataFrame([flattened])


def _to_jsonable_text(value: Any) -> str:
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, sort_keys=True)
    return str(value)


def _extract_payload_section(
    payload: dict[str, Any],
    section_name: str,
    nested_key: str | None = None,
) -> dict[str, Any]:
    section_wrapper = payload.get(section_name, {})
    if not isinstance(section_wrapper, dict):
        return {}

    section_data = section_wrapper.get("data")
    if not isinstance(section_data, dict):
        return {}

    if nested_key is None:
        return section_data

    nested_section = section_data.get(nested_key, {})
    return nested_section if isinstance(nested_section, dict) else {}


def _extract_top_level_dict(payload: dict[str, Any], key: str) -> dict[str, Any]:
    value = payload.get(key, {})
    return value if isinstance(value, dict) else {}


class DETECTANOMALY(nn.Module):
    def __init__(self, vocab_size, d_model, num_classes, nhead=2, num_encoder_layers=3):
        super().__init__()
        self.embed = nn.Embedding(num_embeddings=vocab_size, embedding_dim=d_model)
        encoder_layer = nn.TransformerEncoderLayer(
            d_model=d_model,
            nhead=nhead,
            batch_first=True,
        )
        self.transformer = nn.TransformerEncoder(
            encoder_layer,
            num_layers=num_encoder_layers,
        )
        self.linear_1 = nn.Linear(d_model, 128)
        self.relu = nn.ReLU()
        self.dropout = nn.Dropout(0.2)
        self.linear_2 = nn.Linear(128, 256)
        self.linear_3 = nn.Linear(256, 512)
        self.linear_4 = nn.Linear(512, num_classes)

    def forward(self, x, attention_mask):
        embedded_x = self.embed(x)
        transformer_output = self.transformer(
            embedded_x,
            src_key_padding_mask=(attention_mask == 0),
        )
        pooled_output = transformer_output.mean(dim=1)

        x = self.linear_1(pooled_output)
        x = self.relu(x)
        x = self.dropout(x)
        x = self.linear_2(x)
        x = self.relu(x)
        x = self.linear_3(x)
        x = self.relu(x)
        return self.linear_4(x)

    def predict(self, input_ids, attention_mask):
        self.eval()
        with torch.no_grad():
            logits = self.forward(input_ids, attention_mask)
            probabilities = torch.softmax(logits, dim=-1)
            predicted_index = torch.argmax(probabilities, dim=-1).item()
        return predicted_index, probabilities.squeeze(0).cpu().tolist()
