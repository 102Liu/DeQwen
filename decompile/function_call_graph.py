import r2pipe
import networkx as nx
from tqdm import tqdm
import re
import os
import pickle
import argparse

# 解析命令行参数
parser = argparse.ArgumentParser(description='Generate function call graph for binary files.')
parser.add_argument('--root_path', required=True, help='Root directory path')
parser.add_argument('--target_file', required=True, help='Target binary file path (relative to root)')
parser.add_argument('--call_graph_file', required=True, help='Input call graph file path')
parser.add_argument('--output', required=True, help='Output pickle file path')
args = parser.parse_args()

ROOT_PATH = args.root_path
file_path = args.target_file
call_graph_file = args.call_graph_file
output_path = args.output

def fliter_function(function):
    #过滤掉找不到地址的函数
    try:
        vaddr = function['offset']
    except:
        return False
    return True if vaddr != 0 and 'imp.' not in function['name'] else False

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

def get_reachable_nodes(G, start_node):
    # 创建一个新图，包含所有可达节点
    reachable_G = set()
    reachable_G.add(start_node)
    # 添加当前节点和它的所有子孙
    #ancestors = nx.ancestors(G, start_node)
    descendants = nx.descendants(G, start_node)
    #for ancestor in ancestors:
    #    reachable_G.add(ancestor)
    for descendant in descendants:
        reachable_G.add(descendant)

    nodes_to_remove = [node for node in G.nodes() if node not in reachable_G]
    for node in nodes_to_remove:
        G.remove_node(node)
    return G

def r2_decompile(call_graph, path):
    #用radare2初步分析，得到函数列表
    try:
        r2 = r2pipe.open(os.path.join(ROOT_PATH, path))
        r2.cmd("e log.level = 0")
        r2.cmd('aaa')
    except:
        return call_graph
    # 创建有向图
    functions = r2.cmdj('aflj')
    depend_files = r2.cmdj('ilj')
    functions_list = list(filter(fliter_function, functions))
    del functions
    functions_dic = {}
    #print('Initializing...')
    for func in functions_list:
        #初始化各函数节点
        vaddr = func['offset']
        r2.cmd(f's {hex(vaddr)}')
        asm = r2.cmd('pdf')
        cuted_asm = cut_asm(asm).strip()
        pdg = r2.cmd("pdg").strip()
        func_signature = func['signature']
        func_name = func['name']
        functions_dic[func_name] = FunctionNode(path, func_name, vaddr, cuted_asm, func_signature, pdg)
        call_graph.add_node(functions_dic[func_name])

    #print('Building function call graph')
    for func in functions_list:
        #找到每个函数的调用情况，构建函数调用图
        vaddr = func['offset']
        r2.cmd(f's {hex(vaddr)}')
        pdfj = r2.cmdj("pdfj")
        ops = pdfj['ops']
        func_name = func['name']
        calls = []
        for op in ops:
            if op['type'] == 'cjmp' or op['type'] == 'jmp' or op['type'] == 'call':
                calls.append(op['opcode'].split(' ')[-1])

        agcj = r2.cmdj("agcj")
        if len(agcj) > 0 and agcj[0]['imports'] != []:
            calls.extend(agcj[0]['imports'])
        calls = list(set(calls))
        for call in calls:
            call_name = r2.cmd("afn @ " + str(call)).strip()
            
            if call_name != '' and call_name != func_name and call_name in functions_dic and func_name in functions_dic:
                caller = functions_dic[func_name]
                callee = functions_dic[call_name]
                # 添加前检查是否形成环
                if not nx.has_path(call_graph, callee, caller):
                    call_graph.add_edge(caller, callee)
            
            if 'imp.' in call_name:
                called_name = call_name.replace('imp.', '')
                for node in call_graph.nodes():
                    if node.name == called_name and os.path.basename(node.file_path) in depend_files and func_name in functions_dic:
                        caller = functions_dic[func_name]
                        callee = node
                        # 添加前检查是否形成环
                        if not nx.has_path(call_graph, callee, caller):
                            call_graph.add_edge(caller, callee)
                        break
    r2.quit()
    return call_graph

# 读取文件调用图
file_graph = nx.drawing.nx_agraph.read_dot(call_graph_file)
file_graph = get_reachable_nodes(file_graph, file_path)
sorted_files = list(nx.topological_sort(file_graph))[::-1]

call_graph = nx.DiGraph()
for file in tqdm(sorted_files):
    call_graph = r2_decompile(call_graph, file)

# 保存结果
with open(output_path, "wb") as f:
    pickle.dump(call_graph, f)