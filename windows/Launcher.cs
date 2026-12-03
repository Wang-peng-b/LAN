using System;
using System.Diagnostics;
using System.IO;

internal static class Launcher
{
    private static int Main(string[] args)
    {
        string root = AppDomain.CurrentDomain.BaseDirectory;
        string python = Path.Combine(root, "python", "pythonw.exe");
        string script = Path.Combine(root, "launcher.py");
        try
        {
            string flags = "";
            foreach (string arg in args)
            {
                switch (arg.ToLowerInvariant())
                {
                    case "--autostart":
                    case "--no-autostart":
                    case "--open-browser":
                    case "--no-browser":
                        flags += " " + arg.ToLowerInvariant();
                        break;
                    default:
                        throw new ArgumentException("Unsupported launcher argument.");
                }
            }

            if (!File.Exists(python) || !File.Exists(script) ||
                !File.Exists(Path.Combine(root, "server.py")))
                throw new FileNotFoundException("Extract the complete LAN Transfer portable ZIP.");

            using (Process child = Process.Start(new ProcessStartInfo(python, "-B \"" + script + "\"" + flags)
            {
                WorkingDirectory = root,
                UseShellExecute = false,
                CreateNoWindow = true
            }))
            {
                if (child == null)
                    throw new InvalidOperationException("Could not start the bundled runtime.");
            }
            return 0;
        }
        catch (Exception error)
        {
            try
            {
                string logDir = Path.Combine(root, "logs");
                Directory.CreateDirectory(logDir);
                File.AppendAllText(Path.Combine(logDir, "startup-error.log"),
                    error.Message + Environment.NewLine);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            return 1;
        }
    }
}
