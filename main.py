import sys
import os

sys.dont_write_bytecode = True

if getattr(sys, 'frozen', False):
    base_dir = os.path.dirname(sys.executable)
else:
    base_dir = os.path.dirname(os.path.abspath(__file__))

os.chdir(base_dir)

try:
    from ui.gui import App
except Exception as e:
    import tkinter.messagebox as mb
    mb.showerror("Import Error", f"Failed to load modules:\n{e}\n\n请确保已安装依赖:\npip install customtkinter")
    sys.exit(1)


def main():
    try:
        app = App()
        app.mainloop()
    except KeyboardInterrupt:
        import os
        os._exit(0)
    except Exception as e:
        try:
            import tkinter.messagebox as mb
            mb.showerror("Runtime Error", f"Application error:\n{e}")
        except:
            print(f"Error: {e}")


if __name__ == "__main__":
    main()
