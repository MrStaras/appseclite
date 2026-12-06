import csv
from pathlib import Path

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PRETRAINED_MODEL_NAME = "microsoft/MiniLM-L12-H384-uncased"
SAVED_MODEL_DIR = str(PROJECT_ROOT / "models" / "stage1_minilm")
DEFAULT_TRAIN_CSV = str(PROJECT_ROOT / "data" / "training_data.csv")


def load_base_model():
    """
    Loads the untrained MiniLM base model and tokenizer onto the GPU (or CPU).
    - torch.cuda.is_available() checks the NVIDIA driver and returns True (GPU found) or False.
    - "cuda" if ... else "cpu" picks "cuda" when True, or "cpu" when False.
    - torch.device(...) creates the PyTorch device object saved in compute_device.
    - num_labels=2 configures the output layer for two classes: 0 (benign) and 1 (attack).
    """
    compute_device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(PRETRAINED_MODEL_NAME)
    model = AutoModelForSequenceClassification.from_pretrained(
        PRETRAINED_MODEL_NAME, num_labels=2
    )
    model.to(compute_device)
    return tokenizer, model, compute_device


def predict_attack_score(text: str, tokenizer, model, compute_device) -> float:
    """
    Scores a single text string with the Stage 1 model.
    Returns a probability float between 0.0 (benign) and 1.0 (attack).
    """
    # Switch to evaluation mode (turns off training-only layers like Dropout).
    model.eval()
    encoded_inputs = tokenizer(
        text, return_tensors="pt", truncation=True, max_length=128
    )
    # Move tokenized inputs to the same GPU/CPU device as the model.
    encoded_inputs = encoded_inputs.to(compute_device)

    # Disable gradient tracking to save VRAM and speed up prediction.
    with torch.no_grad():
        outputs = model(**encoded_inputs)
        # Convert raw model logits into probabilities that sum to 1.0.
        probabilities = torch.softmax(outputs.logits, dim=1)

    # Return class 1 (attack) probability for row 0 as a normal Python float.
    return probabilities[0][1].item()


def load_csv_data(csv_path: str) -> tuple[list[str], list[int]]:
    """
    Reads a training or test CSV file with 'text' and 'label' columns.
    Returns two parallel lists: raw payload strings and integer labels (0 or 1).
    """
    texts, labels = [], []
    with open(csv_path, encoding="utf-8") as csv_file:
        # DictReader reads each CSV row as a dict keyed by column headers.
        for row in csv.DictReader(csv_file):
            texts.append(row["text"])
            # Convert string "0"/"1" from CSV into int for PyTorch loss math.
            labels.append(int(row["label"]))
    return texts, labels


def train_stage1(
    csv_path: str = DEFAULT_TRAIN_CSV,
    epochs: int = 3,
    batch_size: int = 16,
    learning_rate: float = 3e-5,
):
    """
    Fine-tunes the MiniLM base model on labeled benign/attack CSV data.
    Processes examples in small GPU batches to fit in 4 GB VRAM, then saves
    the trained weights and tokenizer to SAVED_MODEL_DIR for later reuse.
    """
    tokenizer, model, compute_device = load_base_model()
    texts, labels = load_csv_data(csv_path)
    # AdamW updates the model's weights using small steps (learning_rate).
    optimizer = torch.optim.AdamW(model.parameters(), lr=learning_rate)

    # Switch to training mode (enables Dropout to reduce memorization).
    model.train()
    for epoch_number in range(epochs):
        total_loss = 0.0
        for start_index in range(0, len(texts), batch_size):
            batch_texts = texts[start_index : start_index + batch_size]
            batch_labels = torch.tensor(
                labels[start_index : start_index + batch_size],
                device=compute_device,
            )

            # Pad shorter texts in this batch to equal length (max 128 tokens).
            encoded_batch = tokenizer(
                batch_texts,
                padding=True,
                truncation=True,
                max_length=128,
                return_tensors="pt",
            ).to(compute_device)

            # 1. Clear gradients left over from the previous batch.
            optimizer.zero_grad()
            # 2. Forward pass: predict on this batch and compute Cross-Entropy loss.
            outputs = model(**encoded_batch, labels=batch_labels)
            # 3. Backpropagation: compute how each weight contributed to the loss.
            outputs.loss.backward()
            # 4. Update model weights to lower future loss.
            optimizer.step()
            # Move scalar loss off GPU to a Python float for epoch logging.
            total_loss += outputs.loss.item()

        print(f"Epoch {epoch_number + 1}/{epochs} finished | Total loss: {total_loss:.2f}")

    # Save fine-tuned weights and tokenizer to disk so proxy startup skips training.
    model.save_pretrained(SAVED_MODEL_DIR)
    tokenizer.save_pretrained(SAVED_MODEL_DIR)
    print(f"Saved fine-tuned model to {SAVED_MODEL_DIR}")


def load_trained_model(model_dir: str = SAVED_MODEL_DIR):
    """
    Reloads the saved fine-tuned model and tokenizer from disk onto GPU (or CPU).
    Called by the proxy server and test scripts so training does not run again.
    """
    compute_device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForSequenceClassification.from_pretrained(model_dir)
    model.to(compute_device)
    return tokenizer, model, compute_device


# Runs train_stage1() only when executing this file directly (e.g. python -m src.stage1_gpu).
# When another module imports from stage1_gpu.py, __name__ is "src.stage1_gpu", so this is skipped.
if __name__ == "__main__":
    train_stage1()
