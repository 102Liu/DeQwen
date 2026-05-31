# DomDec

This repository contains the code implementation for DomDec.

## Repository Structure

```
├── dataset/           # Dataset files
├── decompile/         # Decompilation code
├── llamafactory-yaml/ # LLaMAFactory configuration files for training and LoRA merging
├── models/           # Model files
└── requirements.txt  # Python dependencies
```

## Setup Instructions

### 1. Environment Preparation

1. Install required dependencies:
   ```bash
   pip install -r requirements.txt
   ```

2. Download the Qwen2.5-Coder-7B-Instruct model:
   ```bash
   huggingface-cli download Qwen/Qwen2.5-Coder-7B-Instruct --local-dir /path/to/Qwen2.5-Coder-7B-Instruct --local-dir-use-symlinks False
   ```

## Training Pipeline (Optional)

### Dataset Construction

The training datasets can be obtained from the following sources:

- **ACT-Decompile, Auto-Kernel, and Open5GS dataset**: Available at https://drive.google.com/file/d/1lnw7q6aq-Ic0-uIR8Jv5dI8ZK2zSgmQe/
- **ExeBench dataset**: Available at https://github.com/jordiae/exebench
- **C version of HumanEval dataset**: Available at https://github.com/albertan017/LLM4Decompile#humaneval-decompile

Due to institutional confidentiality policies, the dataset X-OTA-2021 is currently not publicly available.

### Dataset Filtering

```bash
cd dataset
python filter_dataset.py --input /path/to/row_dataset.json --output /path/to/filtered_dataset.jsonl --num_proc 16
```

### Model Fine-tuning

Before training, configure the `/path/to/LLaMA-Factory/data/dataset_info.json` file according to the instructions at https://github.com/hiyouga/LLaMA-Factory.

#### Three-Stage Training Process:

**Stage 1:**
```bash
llamafactory-cli train llamafactory-yaml/train-step1.yaml
```

**Stage 2:**
```bash
llamafactory-cli train llamafactory-yaml/train-step2.yaml
```

**Stage 3:**
```bash
llamafactory-cli train llamafactory-yaml/train-step3.yaml
```

## LoRA Model Merging

After training, merge the LoRA adapters with the base model:

**Stage 1 Merge:**
```bash
llamafactory-cli export llamafactory-yaml/merge-step1.yaml
```

**Stage 2 Merge:**
```bash
llamafactory-cli export llamafactory-yaml/merge-step2.yaml
```

**Stage 3 Merge:**
```bash
llamafactory-cli export llamafactory-yaml/merge-step3.yaml
```

## Binary Decompilation

### 1. Generate Binary Call Graph

```bash
cd decompile
python binary_call_graph.py --root_path /path/to/root --output /path/to/call_graph_file.dot
```

### 2. Extract Cross-File Function Call Graph

```bash
python function_call_graph.py --root_path /path/to/root --target_file /path/to/target_file --call_graph_file /path/to/call_graph_file.dot --output /path/to/output.pickle
```

### 3. Decompile Binary Files

```bash
python decompile.py --model_path /path/to/model --graph_file /path/to/graph --target_funcs /path/to/target_funcs --output /path/to/output.jsonl
```

