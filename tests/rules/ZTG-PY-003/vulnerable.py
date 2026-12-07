import os
import subprocess


def backup(folder):
    subprocess.run(f"tar czf backup.tgz {folder}", shell=True)
    os.system("rm -rf " + folder)
