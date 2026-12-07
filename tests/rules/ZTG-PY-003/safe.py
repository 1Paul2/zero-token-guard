import os
import subprocess


def backup(folder):
    subprocess.run(["tar", "czf", "backup.tgz", folder], check=True)
    subprocess.run("git status", shell=True)
    os.system("clear")
