import os
import json
import re
import jsonlines
from tqdm import tqdm
import tree_sitter_c, tree_sitter_cpp
from tree_sitter import Language, Parser
from datasets import load_dataset, Dataset
from datasketch import MinHash, MinHashLSH
import argparse

parser = argparse.ArgumentParser(description='Filter and deduplicate code dataset')
parser.add_argument('--input', type=str, required=True, help='Input JSON file path')
parser.add_argument('--output', type=str, required=True, help='Output JSONL file path')
parser.add_argument('--num_proc', type=int, default=60, help='Number of processes for filtering')
args = parser.parse_args()

input_file = args.input
output_file = args.output
num_proc = args.num_proc

C_LANGUAGE = Language(tree_sitter_c.language())
CPP_LANGUAGE = Language(tree_sitter_cpp.language())
c_parser = Parser(C_LANGUAGE)
cpp_parser = Parser(CPP_LANGUAGE)

def check_syntax(code):
    # 检查代码是否有语法错误
    tree_c = c_parser.parse(bytes(code, "utf8"))
    tree_cpp = cpp_parser.parse(bytes(code, "utf8"))
    return not (tree_c.root_node.has_error and tree_cpp.root_node.has_error)

SYMBOLS = {'}':'{', ']':'[', ')':'('}
SYMBOLS_L, SYMBOLS_R = SYMBOLS.values(), SYMBOLS.keys()
def check(s):
    # 检查括号是否匹配
    arr = []
    for c in s:
        if c in SYMBOLS_L:
            arr.append(c)
        elif c in SYMBOLS_R:
            if arr and arr[-1] == SYMBOLS[c]:
                arr.pop()
            else:
                return False
    return not arr

def count_non_empty_chars(s):
    # 计算非空字符数
    return len(s.replace(" ", "").replace("\n", "").replace("\t", ""))
    
def cut_asm(pdf):
    # 精简r2汇编代码
    pdf = pdf.split('\n')
    pattern = r"^(.*?)(0x[0-9a-fA-F]+)\s+([0-9a-fA-F.]{2,12})"
    ass = ''
    for line in pdf:
        line  = line.replace('┌', '').replace('└', '').replace('│', '').replace('╎', '').replace('─', '').replace('>', '').replace('<','').strip()
        line = re.sub(r'\s+', ' ', line)
        match = re.match(pattern, line)
        if match:
            ass+= match.groups()[1] + line[match.span()[1]:] + '\n'
        else:
            ass+= line+ '\n'
    return ass
    
def clean_dataset(item):
    # 筛选数据集
    if count_non_empty_chars(item["source_code"]) < 50:
        return False
    if '{' not in item['source_code']:
        return False
    if '}' not in item['source_code']:
        return False
    if '(' not in item['source_code']:
        return False
    if ')' not in item['source_code']:
        return False
    if len(item["source_code"].strip().split('\n')) < 6:
        return False
    if not check(item['source_code']) or not check_syntax(item['source_code']):
        return False
    return True
    
def extract_unigrams(code):
    return set(re.findall(r'\W+', code))

def create_minhash(tokens, num_perm=128):
    m = MinHash(num_perm=num_perm)
    for token in tokens:
        m.update(token.encode('utf8'))
    return m

def deduplicate_dataset(dataset: Dataset, threshold: float = 0.85, num_perm: int = 256) -> Dataset:
    # 代码去重
    lsh = MinHashLSH(threshold=threshold, num_perm=num_perm)
    minhashes = {}
    unique_indices = []
    
    for idx, example in tqdm(enumerate(dataset), total=len(dataset)):
        code = example['source_code']
        tokens = extract_unigrams(code)
        mh = create_minhash(tokens, num_perm)
        minhashes[idx] = mh

        if not lsh.query(mh):
            lsh.insert(idx, mh)
            unique_indices.append(idx)
    return dataset.select(unique_indices)

row_dataset = load_dataset('json', data_files=input_file)
dataset = row_dataset.filter(clean_dataset, num_proc=num_proc)
dataset = deduplicate_dataset(dataset)

with jsonlines.open(output_file, 'w') as writer:
    for item in dataset:
        writer.write(item)