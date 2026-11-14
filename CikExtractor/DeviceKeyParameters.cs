using CikExtractor.Models;

namespace CikExtractor;

internal record DeviceKeyParameters(byte[] EncryptedLicense)
{
    public static DeviceKeyParameters? DumpParameters(RegistryManager registryManager)
    {
        var deviceLicenses = registryManager.Licenses.Where(x => x.LicenseType == LicenseType.Device).ToList();

        if (0 >= deviceLicenses.Count)
        {
            ConsoleLogger.WriteErrLine("No device license found.");
            return null;
        }

        if (deviceLicenses.Count > 1)
        {
            ConsoleLogger.WriteErrLine("More than one device license found.");
            return null;
        }

        var license = deviceLicenses.First();

        if (license.EncryptedDeviceKey == null)
        {
            ConsoleLogger.WriteErrLine("Device license did not contain an encrypted device key.");
            return null;
        }

        return new DeviceKeyParameters(license.EncryptedDeviceKey);
    }
}