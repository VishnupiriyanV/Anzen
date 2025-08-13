import os
import shutil
from git import Repo

# Clone into local directory
repo_url = input()
repo = Repo.clone_from(repo_url, "./cloned")

extensions = [".cs", ".go", ".java", ".js", ".kt", 
".kts", ".py", ".ts", ".c", ".cpp", ".cc", 
".cxx", ".h", ".hpp", ".hh", ".hxx", ".jsx", 
".rb", ".scala", ".swift", ".rs", ".php", 
".tf", ".tfvars", ".hcl", ".generic", 
".json", ".ex", ".exs", ".cls", ".trigger", ".dart"]

# Create clonedf dir
os.makedirs("./clonedf")

# Pwd
path = os.path.abspath(os.getcwd())

# Traversing the cloned directory
for root, dirs, files in os.walk("./cloned"):
     for file in files:
      name_ext = file.split(".")
      print(name_ext)
      if "." + name_ext[1] in extensions:
         fpath = os.path.abspath(file)
         shutil.move(fpath, path + clonedf)
         
shutil.rmtree(path + "cloned")