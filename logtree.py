import sys
import pandas as pd
import openai
from anytree import Node, RenderTree
from graphviz import Digraph

openai.api_key= ""
def get_completion(prompt, model="gpt-4.1"):
    messages = [{"role": "user", "content": prompt}]
    response = openai.chat.completions.create(
        model=model,
        messages=messages,
        temperature=0.3,
    )
    return response.choices[0].message.content

def buildTree(df, nodes):
   for index, row in df.iterrows():
    # Check if it's creating a process
    if 'ParentProcessId: ' in row['Task Category'] and 'ProcessId: ' in row['Task Category']:
          # Get information of creation process
          parent_pid = row['Task Category'].split('ParentProcessId: ')[1].split('\r')[0].strip()
          child_pid = row['Task Category'].split('ProcessId: ')[1].split('\r')[0].strip()
          commandLine = row['Task Category'].split('CommandLine: ')[1].split('\r')[0].strip()
          pCommandLine = row['Task Category'].split('ParentCommandLine: ')[1].split('\r')[0].strip()
          if 'OriginalFileName: ' in row['Task Category']:
              image_name = row['Task Category'].split('OriginalFileName: ')[1].split('\r')[0].strip()
          else:
              image_name = "Unknown" 
          logs = df[df['Task Category'].str.contains(f'ProcessId: {child_pid}', na=False)]
          # Child node
          if child_pid not in nodes:
              nodes[child_pid] = Node(name=image_name, pid=child_pid, logs=pd.DataFrame(logs), commandLine=commandLine, pCommandLine = pCommandLine)

          # Create parent node if it doesn't exist
          if parent_pid not in nodes:
              # Try to find the parent's image name in the DataFrame
              parent_row = df[df['Task Category'].str.contains(f'ProcessId: {parent_pid}', na=False)]
              if not parent_row.empty:
                  parent_task_category = parent_row['Task Category'].iloc[0]
                  if 'OriginalFileName: ' in parent_task_category:
                      parent_image_name = parent_task_category.split('OriginalFileName: ')[1].split('\r')[0].strip()
                  else:
                      parent_image_name = "Unknown"  # Default name if OriginalFileName is missing
                  nodes[parent_pid] = Node(name=parent_image_name, pid=parent_pid, logs=pd.DataFrame(logs), commandLine=commandLine, pCommandLine = pCommandLine)  # Store PID as an attribute
              else:
                  nodes[parent_pid] = Node(name="Unknown", pid=parent_pid, logs=pd.DataFrame(logs), commandLine=commandLine, pCommandLine = pCommandLine)  # Default name for parent if not found
          # Set parent of child
          nodes[child_pid].parent = nodes[parent_pid]


def visualize_process_tree_with_descriptions(root_nodes):
    dot = Digraph(comment='Sysmon Process Tree', format='pdf', node_attr={'fontsize': '100pt'})
    dot.attr(rankdir='LR', labelfontsize = "auto")

    visited = set()

    def traverse_and_add(node):
        if node.pid in visited:
            return
        visited.add(node.pid)
        thisLogs = ""
        for index, row in node.logs.iterrows():
          if (row['Event ID'] == 'Process Create (rule: ProcessCreate)' or 
                row['Event ID'] == 'Network connection detected (rule: NetworkConnect)' or
                row['Event ID'] == 'File created (rule: FileCreate)'):
            thisLogs += row['Task Category']

        prompt = (
            f"Describe the behavior of the following process based on its details concisely, make it into two sentences at most and easily understandable by a layman:\n"
            f"Process Name: {node.name}\n"
            f"PID: {node.pid}\n"
            f"Command Line: {node.commandLine[:500]}\n"
            f"Parent Command Line: {node.pCommandLine}\n"
            f"Sysmon Logs: {thisLogs} \n"
        )
        description = get_completion(prompt)

        def insert_line_breaks(text, max_length):
          return '\n'.join(text[i:i+max_length] for i in range(0, len(text), max_length))

        formatted_text = insert_line_breaks(description, 75)

        node.description = formatted_text

        label = f"{node.name}\nPID: {node.pid}\n{insert_line_breaks(node.commandLine[:200], 75)}\n{node.description}"
        dot.node(node.pid, label=label, fontsize = "20")

        if node.parent:
          dot.edge(node.parent.pid, node.pid)

        for child in node.children:
          traverse_and_add(child)

    #Process all root nodes
    for root in root_nodes:
        traverse_and_add(root)

    dot.render('/content/sysmon_tree_with_ai', view=True)

def main():
  fileName = ""
  if len(sys.argv) > 1:
    fileName = sys.argv[1]
  else:
    print("No arguments provided.")
    return
  # Load CSV
  df = pd.read_csv(fileName).loc[::-1]
  nodes = {}

  buildTree(df, nodes)
  # Find roots
  root_nodes = [node for node in nodes.values() if node.name == 'olk.exe']

  input = ""
  # Print the tree
  for root in root_nodes:
    for pre, _, node in RenderTree(root):
      print(f"{pre}{node.name} (PID: {node.pid}) CommandLine: {node.commandLine[:500] if node.name != "msedgewebview2.exe" else ""}")
      input += (f"{pre}{node.name} (PID: {node.pid}) CommandLine: {node.commandLine[:500] if node.name != "msedgewebview2.exe" else ""}")

  prompt = "Please describe what's happening given the following sequence of events, represented as sysmon log:" + input
  response = get_completion(prompt)
  print(response)
  visualize_process_tree_with_descriptions(root_nodes)
   

if __name__ == '__main__':
  main()