import subprocess
import time
import sys
import os
import platform

def check_and_install_dependencies():
    print("[*] Checking for required dependencies...")
    deps = ["uvicorn", "fastapi", "scapy", "requests", "python-dotenv"]
    for dep in deps:
        try:
            __import__(dep.replace("-", "_"))
        except ImportError:
            print(f"[!] Missing {dep}. Attempting to install...")
            subprocess.check_call([sys.executable, "-m", "pip", "install", dep])
    print("[+] All dependencies verified.")

def start_backend():
    print("[*] Starting Backend (FastAPI)...")
    cwd = os.path.join(os.getcwd(), "backend")
    # Using python -m uvicorn to ensure it uses the current environment's uvicorn
    return subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"],
        cwd=cwd
    )

def start_frontend():
    print("[*] Starting Frontend (Vite)...")
    cwd = os.path.join(os.getcwd(), "frontend")
    # Determine if we should use npm.cmd on Windows
    shell = platform.system() == "Windows"
    npm_cmd = "npm.cmd" if shell else "npm"
    return subprocess.Popen(
        [npm_cmd, "run", "dev"],
        cwd=cwd,
        shell=shell
    )

def start_agent():
    print("[*] Starting IDS Agent (Scapy)...")
    cwd = os.path.join(os.getcwd(), "ids_agent")
    
    # Check for admin privileges on Windows for Scapy
    if platform.system() == "Windows":
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            print("[!] WARNING: IDS Agent may fail to capture packets without Administrator privileges.")
            print("[!] Please restart this script as Administrator for full functionality.")

    return subprocess.Popen(
        [sys.executable, "main.py"],
        cwd=cwd
    )

def main():
    print("="*40)
    print("      VIGILIX REAL-TIME IDS SYSTEM      ")
    print("="*40)
    
    check_and_install_dependencies()
    
    processes = []
    try:
        # 1. Start Backend
        be_proc = start_backend()
        processes.append(be_proc)
        time.sleep(3) # Wait for backend to initialize
        
        # 2. Start Frontend
        fe_proc = start_frontend()
        processes.append(fe_proc)
        time.sleep(2)
        
        # 3. Start Agent
        agent_proc = start_agent()
        processes.append(agent_proc)
        
        print("\n[+] All systems GO!")
        print("[+] Backend: http://localhost:8000")
        print("[+] Frontend: http://localhost:5173")
        print("[+] Press Ctrl+C to stop all components.\n")
        
        # Keep the script running
        while True:
            time.sleep(1)
            # Check if any process died
            for p in processes:
                if p.poll() is not None:
                    print(f"[!] Process {p.args} exited unexpectedly.")
                    raise KeyboardInterrupt

    except KeyboardInterrupt:
        print("\n[*] Shutting down Vigilix components...")
        for p in processes:
            p.terminate()
        print("[+] Shutdown complete.")

if __name__ == "__main__":
    main()
