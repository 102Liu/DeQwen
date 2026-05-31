import os
import magic
import r2pipe
from collections import defaultdict
import argparse

# Parse command-line arguments
parser = argparse.ArgumentParser(description='Generate a call graph for binary files.')
parser.add_argument('--root_path', required=True, help='Root directory to search for binary files')
parser.add_argument('--output', required=True, help='Output DOT file path')
args = parser.parse_args()

root_path = args.root_path
output_path = args.output

# 初始化数据结构
binary_files = []
call_graph = defaultdict(set)
binary_names = set()

# 递归查找所有二进制文件
for root, dirs, files in os.walk(root_path):
    for file in files:
        file_path = os.path.join(root, file)
        # 使用python-magic检查文件类型
        mime = magic.Magic(mime=True)
        file_type = mime.from_file(file_path)
        
        # 检查是否为可执行文件
        if 'application/x-executable' in file_type or 'application/x-sharedlib' in file_type:
            rel_path = os.path.relpath(file_path, root_path)
            binary_files.append(rel_path)
            binary_names.add(os.path.basename(file_path))

# 分析每个二进制文件的调用关系
for binary_path in binary_files:
    abs_path = os.path.join(root_path, binary_path)
    
    try:
        r2 = r2pipe.open(abs_path)        
        # 获取库导入信息
        imports = r2.cmdj('ilj')
        
        if imports:
            for imp in imports:
                lib_name = imp['name']
                # 检查导入的库名是否匹配文件夹中的二进制文件
                for binary_name in binary_names:
                    if binary_name == lib_name:
                        # 找到匹配的二进制文件路径
                        for target_path in binary_files:
                            if os.path.basename(target_path) == binary_name:
                                call_graph[binary_path].add(target_path)
        r2.quit()
        
    except:
        pass

# 生成DOT格式的调用图
with open(output_path, 'w') as f:
    f.write('digraph CallGraph {\n')
    f.write('    rankdir=TB;\n')
    f.write('    node [shape=box, style=filled, fillcolor=lightblue];\n')
    
    # 添加所有节点
    all_nodes = set()
    for caller in call_graph:
        all_nodes.add(caller)
        for callee in call_graph[caller]:
            all_nodes.add(callee)
    
    # 如果没有调用关系，显示所有二进制文件
    if not all_nodes:
        all_nodes = set(binary_files)
    
    for node in sorted(all_nodes):
        escaped_node = node.replace('/', '\\/')
        f.write(f'    "{escaped_node}";\n')
    
    # 添加边
    for caller in sorted(call_graph.keys()):
        for callee in sorted(call_graph[caller]):
            escaped_caller = caller.replace('/', '\\/')
            escaped_callee = callee.replace('/', '\\/')
            f.write(f'    "{escaped_caller}" -> "{escaped_callee}";\n')
    
    f.write('}\n')