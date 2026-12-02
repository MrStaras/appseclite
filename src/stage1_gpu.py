import csv

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

PRETRAINED_MODEL_NAME = "microsoft/MiniLM-L12-H384-uncased"
SAVED_MODEL_DIR = "models/stage1_minilm"


def load_base_model():
    """
    Selects which hardware chip PyTorch uses for math:
    - torch.cuda.is_available() checks the NVIDIA driver and returns True (GPU found) or False.
    - "cuda" if ... else "cpu" picks the string "cuda" when True, or "cpu" when False.
    - torch.device(...) takes that string and creates the PyTorch device object saved in compute_device.
    """
    compute_device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(PRETRAINED_MODEL_NAME)
    model = AutoModelForSequenceClassification.from_pretrained(
        PRETRAINED_MODEL_NAME, num_labels=2
    )
    model.to(compute_device)
    return tokenizer, model, compute_device


def predict_attack_score(text: str, tokenizer, model, compute_device) -> float:
    model.eval()
    encoded_inputs = tokenizer(
        text, return_tensors="pt", truncation=True, max_length=128
    )
    encoded_inputs = encoded_inputs.to(compute_device)
    with torch.no_grad():
        outputs = model(**encoded_inputs)
        probabilities = torch.softmax(outputs.logits, dim=1)
    return probabilities[0][1].item()


def load_csv_data(csv_path: str) -> tuple[list[str], list[int]]:
    texts, labels = [], []
    with open(csv_path, encoding="utf-8") as csv_file:
        for row in csv.DictReader(csv_file):
            texts.append(row["text"])
            labels.append(int(row["label"]))
    return texts, labels


def train_stage1(
    csv_path: str = "data/training_data.csv",
    epochs: int = 3,
    batch_size: int = 16,
    learning_rate: float = 3e-5,
):
    tokenizer, model, compute_device = load_base_model()
    texts, labels = load_csv_data(csv_path)
    optimizer = torch.optim.AdamW(model.parameters(), lr=learning_rate)

    model.train()
    for epoch_number in range(epochs):
        total_loss = 0.0
        for start_index in range(0, len(texts), batch_size):
            batch_texts = texts[start_index : start_index + batch_size]
            batch_labels = torch.tensor(
                labels[start_index : start_index + batch_size],
                device=compute_device,
            )

            encoded_batch = tokenizer(
                batch_texts,
                padding=True,
                truncation=True,
                max_length=128,
                return_tensors="pt",
            ).to(compute_device)

            optimizer.zero_grad()
            outputs = model(**encoded_batch, labels=batch_labels)
            outputs.loss.backward()
            optimizer.step()
            total_loss += outputs.loss.item()

        print(f"Epoch {epoch_number + 1}/{epochs} finished | Total loss: {total_loss:.2f}")

    model.save_pretrained(SAVED_MODEL_DIR)
    tokenizer.save_pretrained(SAVED_MODEL_DIR)
    print(f"Saved fine-tuned model to {SAVED_MODEL_DIR}")


def load_trained_model(model_dir: str = SAVED_MODEL_DIR):
    compute_device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForSequenceClassification.from_pretrained(model_dir)
    model.to(compute_device)
    return tokenizer, model, compute_device

if __name__ == "__main__":
    train_stage1()