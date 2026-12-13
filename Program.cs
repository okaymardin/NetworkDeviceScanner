using System.Text;

namespace NetworkDeviceScanner;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        // Tarama sırasında çok sayıda eşzamanlı (bloklayan) ARP sorgusu yapılıyor.
        ThreadPool.SetMinThreads(256, 256);
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        _ = Services.OuiLookup.PreloadAsync();

        ApplicationConfiguration.Initialize();
        Application.Run(new UI.MainForm());
    }
}
