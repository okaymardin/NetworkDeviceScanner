using System.Collections;
using NetworkDeviceScanner.Models;

namespace NetworkDeviceScanner.UI;

/// <summary>Cihaz listesi sıralayıcısı (IP ve süre sütunları sayısal sıralanır).</summary>
public sealed class ListViewColumnSorter : IComparer
{
    public int Column { get; set; }
    public SortOrder Order { get; set; } = SortOrder.Ascending;

    public int Compare(object? x, object? y)
    {
        if (x is not ListViewItem a || y is not ListViewItem b) return 0;
        int result;
        if (Column == 0 && a.Tag is DeviceInfo da && b.Tag is DeviceInfo db)
        {
            result = da.SortKey.CompareTo(db.SortKey);
        }
        else if (Column == 4)
        {
            result = ParseNum(a.SubItems[4].Text).CompareTo(ParseNum(b.SubItems[4].Text));
        }
        else
        {
            string sa = a.SubItems.Count > Column ? a.SubItems[Column].Text : "";
            string sb = b.SubItems.Count > Column ? b.SubItems[Column].Text : "";
            result = string.Compare(sa, sb, StringComparison.CurrentCultureIgnoreCase);
        }
        return Order == SortOrder.Descending ? -result : result;
    }

    private static long ParseNum(string s) => long.TryParse(s, out var v) ? v : long.MaxValue;
}
