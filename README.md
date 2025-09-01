# Living off the Land Attack Detection Project

## Team Members: 
Tinh Nguyen & Tina Chen w/ Professsor Jun Xu

## Overview
The goal of this project is to detect Living off the Land (LoTL) attacks from emails on email clients targeting Windows systems and detect the occurrences of known LOTL activities. We did this by logging the system and turn them into something human readable for security personnel to easily parse and better detect attacks.

## What is a Living off the Land (LoTL) Attack?
Living off the Land (LoTL) attacks involve using legitimate, pre-installed system tools–such as PowerShell, WMI, or mshta.exe–to perform malicious actions without relying on external malware. This approach allows attackers to remain stealthy and evade traditional detection tools that rely on known signatures or unusual file behavior.

## Process
- **Monitoring:** Set up a monitoring environment using VirtualBox to create a Windows 11 VM to test on. We then monitored the VM using Sysmon.

- **Simulating an Attack:** Wrote scripts embedded in .docm and .pptm files to simulate opening a malicious file from the internet. The script discretely (it opens as a visual indicator just for testing) uses native Windows tools to diguise itself as normal windows operations to gain secrets and runs malicious commands under normal detection. 

- **Parsing:** Logs from compromised or not compromised systems can then be parsed with the python script. The script builds a process tree using the information from the logs and parses out other important information such as command lines, original file names, and network connections. This information is then trimmed down to feed to ChatGPT.

- **Sending to ChatGPT:** Prompt ChatGPT to take the parsed log information and simplify it into human readable text. Can also tell if a LoTL attack occurred with varying accuracy.

- **Visualization:** The information for each process returned from chatgpt it visualized into a graph for ease of use for security personnel.

## Example Output
Videos of scripts found in videos folder
![Output](images/10.png)
![Graph_Snippet](images/graph.png)



