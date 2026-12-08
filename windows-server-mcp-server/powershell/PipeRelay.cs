using System.IO;
using System.Threading.Tasks;

public static class InventoryPipeRelay
{
    public static async Task CopyAsync(Stream source, Stream destination)
    {
        var buffer = new byte[16384];
        int count;
        while ((count = await source.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false)) != 0)
        {
            await destination.WriteAsync(buffer, 0, count).ConfigureAwait(false);
            await destination.FlushAsync().ConfigureAwait(false);
        }
    }
}
