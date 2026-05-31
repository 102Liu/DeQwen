import re
import jsonlines
from transformers import AutoModelForCausalLM, AutoTokenizer
import networkx as nx
from tqdm import tqdm
from check_code import check_code
import pickle
import json
import math
import copy
import argparse

parser = argparse.ArgumentParser(description='Decompile binary functions using LLM')
parser.add_argument('--model_path', type=str, required=True, help='Path to the model')
parser.add_argument('--graph_file', type=str, required=True, help='Path to the graph file')
parser.add_argument('--target_funcs', type=str, required=True, help='Path to target functions file')
parser.add_argument('--output', type=str, required=True, help='Output JSONL file path')
args = parser.parse_args()


model_path = args.model_path
graph_file = args.graph_file
target_funcs = args.target_funcs
output_file = args.output

model = AutoModelForCausalLM.from_pretrained(
    model_path,
    torch_dtype="auto",
    device_map="auto"
)
tokenizer = AutoTokenizer.from_pretrained(model_path)

class FunctionNode:
    #函数节点
    def __init__(self, file_path, name, vaddr, asm_code, signature, ghidra_code):
        self.file_path = file_path
        self.name = name  # 函数名
        self.vaddr = vaddr  # 函数地址
        self.asm_code = asm_code  # 汇编代码
        self.signature = signature  # 函数签名
        self.ghidra_code = ghidra_code  # ghidra反编译的代码
        self.decompiled = False  # 函数被反编译成功
        self.decompiled_code = "" # 反编译的代码
    
    def __hash__(self):
        return hash(self.vaddr)  # 以地址作为唯一标识
    
    def __eq__(self, other):
        return self.vaddr == other.vaddr

    def __repr__(self):
        return f"File({self.file_path})Function({self.name})"

def cut_asm(pdf):
    #对radare2反汇编的结果进行缩减，用正则匹配的方法去掉多余的信息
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

def fliter_function(function):
    #过滤掉找不到地址的函数
    try:
        vaddr = function['offset']
    except:
        return False
    return True if vaddr != 0 and 'imp.' not in function['name'] else False

def llm_decompile(func_nodes,call_graph):
    results = []
    for func_node in tqdm(func_nodes):
        if func_node.asm_code == "":
            continue
        file_path = func_node.file_path

        children = list(call_graph.successors(func_node))
        call_signature = []
        calls_decompile = []
        for child in children:
            if child.decompiled == False:
                call_signature.append(child.signature)
            else:
                calls_decompile.append(child.decompiled_code)
        if call_signature == [] and calls_decompile == []:
            instruction = f"You are a powerful program reversal model, provided with the assembly code of a function. Please decompile into readable and accurate C/C++ code while ensuring semantic equivalence with the assembly. This library serves as a core middleware for Tesla's vehicle system, handling real-time CAN bus data parsing/signal capture while managing cryptographic operations, diagnostic alerts, and power control via asynchronous D-Bus communication."
            input = '###assembly code:\n' + func_node.asm_code
        if call_signature != [] and calls_decompile == []:
            instruction = f"You are a powerful program reversal model, provided with the assembly code of a function and function signatures of externally called functions.Please decompile into readable and accurate C/C++ code while ensuring calls to external functions match their declared signatures. This library serves as a core middleware for Tesla's vehicle system, handling real-time CAN bus data parsing/signal capture while managing cryptographic operations, diagnostic alerts, and power control via asynchronous D-Bus communication."
            input = '###called function signatures:\n' + '\n'.join(call_signature)+ '\n' + '###assembly code:\n' + func_node.asm_code 
            
        if call_signature == [] and calls_decompile != []:
            instruction = f"You are a powerful program reversal model, provided with the assembly code of a function and full implementations of externally called functions.Please decompile into readable and accurate C/C++ code while ensuring consistency between the target function and its dependencies. This library serves as a core middleware for Tesla's vehicle system, handling real-time CAN bus data parsing/signal capture while managing cryptographic operations, diagnostic alerts, and power control via asynchronous D-Bus communication."
            input = '###full called functions:\n' + '\n'.join(calls_decompile)+ '\n' + '###assembly code:\n' + func_node.asm_code 

        if call_signature != [] and calls_decompile != []:
            instruction = f"You are a powerful program reversal model, provided with the assembly code of a function and full implementations or function signatures of externally called functions.Please decompile into readable and accurate C/C++ code while ensuring consistency between the target function and its dependencies. This library serves as a core middleware for Tesla's vehicle system, handling real-time CAN bus data parsing/signal capture while managing cryptographic operations, diagnostic alerts, and power control via asynchronous D-Bus communication."
            input = '###called function signatures:\n' + '\n'.join(call_signature) + '\n###full called functions:\n' + '\n'.join(calls_decompile) + '\n' + '###assembly code:\n' + func_node.asm_code 

        messages = [
            {"role": "system", "content": instruction},
            {"role": "user", "content": input}
        ]
        text = tokenizer.apply_chat_template(
            messages,
            tokenize=False,
            add_generation_prompt=True
        )
        model_inputs = tokenizer([text], return_tensors="pt").to(model.device)
        generated_ids = model.generate(
            **model_inputs,
            max_new_tokens=10000
        )
        generated_ids = [
            output_ids[len(input_ids):] for input_ids, output_ids in zip(model_inputs.input_ids, generated_ids)
        ]

        response = tokenizer.batch_decode(generated_ids, skip_special_tokens=True)[0]
        func_node.decompiled_code = response
        if check_code(response):
            func_node.decompiled = True

        result = {
            'file_path':file_path,
            'name':func_node.name,
            'vaddr':func_node.vaddr,
            'prompt':input,
            'result':response
        }
        results.append(result)
    return results

def get_reachable_nodes(Graph, start_node):
    G = copy.deepcopy(Graph)
    # 创建一个新图，包含所有可达节点
    reachable_G = set()
    reachable_G.add(start_node)
    descendants = nx.descendants(G, start_node)
    for descendant in descendants:
        reachable_G.add(descendant)

    nodes_to_remove = [node for node in G.nodes() if node not in reachable_G]
    for node in nodes_to_remove:
        G.remove_node(node)
    return G

with open(graph_file,'rb') as f:
    call_graph = pickle.load(f)
with open(target_funcs) as f:
    target_functions = json.load(f)
target_functions = set(target_functions)
for target_func in tqdm(target_functions):
    for node in call_graph.nodes():
        if node.name == target_func:
            target_node = node
    try:
        target_graph = get_reachable_nodes(call_graph, target_node)
    except:
        continue

    func_nodes_vaild = {node for node in target_graph.nodes() if node.asm_code != ''and node != target_node}
    func_nodes_reserve = {node for node in target_graph.nodes() if node.name in target_functions}
    func_nodes_deletable = func_nodes_vaild - func_nodes_reserve
    while len(func_nodes_vaild) > 12 and len(func_nodes_deletable) > 0:
        # 计算所有可删除节点的 in_degree 和 1/length 值，用于归一化
        in_degrees = []
        inverse_lengths = []
        
        for node in func_nodes_deletable:
            in_d = target_graph.in_degree(node)
            length = nx.shortest_path_length(target_graph, target_node, node)
            in_degrees.append(in_d)
            inverse_lengths.append(1/length)
        
        # 归一化处理
        min_in_d, max_in_d = min(in_degrees), max(in_degrees)
        min_inv_len, max_inv_len = min(inverse_lengths), max(inverse_lengths)
        
        for node in func_nodes_deletable:
            in_d = target_graph.in_degree(node)
            length = nx.shortest_path_length(target_graph, target_node, node)
            
            # 归一化 in_degree
            if max_in_d - min_in_d != 0:
                normalized_in_d = (in_d - min_in_d) / (max_in_d - min_in_d)
            else:
                normalized_in_d = 0
                
            # 归一化 1/length
            if max_inv_len - min_inv_len != 0:
                normalized_inv_len = (1/length - min_inv_len) / (max_inv_len - min_inv_len)
            else:
                normalized_inv_len = 0
            
            # 计算加权得分
            node.score = 0.5 * normalized_in_d + 0.5 * normalized_inv_len
        sorted_nodes = sorted(func_nodes_deletable, key=lambda x: x.score, reverse=False)
        delete_count = math.ceil(len(sorted_nodes) * 0.1)
        for i in range(delete_count):
            target_graph.remove_node(sorted_nodes[i])
            call_graph.remove_node(sorted_nodes[i])
        target_graph = get_reachable_nodes(target_graph, target_node)
        func_nodes_vaild = {node for node in target_graph.nodes() if node.asm_code != ''and node != target_node}
        func_nodes_reserve = {node for node in target_graph.nodes() if node.name in target_functions}
        func_nodes_deletable = func_nodes_vaild - func_nodes_reserve


sorted_nodes = list(nx.topological_sort(call_graph))[::-1]


results = llm_decompile(sorted_nodes,call_graph)

# 使用命令行参数中的输出路径
with jsonlines.open(output_file, mode='a') as writer:
    for result in results:
        writer.write(result)