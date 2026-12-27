/* ARM64 firmware test only. Never start the candidate image. */
#include <efi.h>
#include <efilib.h>

static BOOLEAN matches(CHAR16 *name, UINT8 expected) {
    UINT8 value = 0xff;
    UINTN size = sizeof value;
    EFI_STATUS status = RT->GetVariable(name, &EfiGlobalVariable, NULL, &size, &value);
    return status == EFI_SUCCESS && size == sizeof value && value == expected;
}

static BOOLEAN check(EFI_HANDLE self, EFI_HANDLE disk, CHAR16 *path, BOOLEAN allowed) {
    EFI_DEVICE_PATH *file = FileDevicePath(disk, path);
    if (file == NULL)
        return FALSE;
    EFI_HANDLE image = NULL;
    EFI_STATUS status = BS->LoadImage(FALSE, self, file, NULL, 0, &image);
    FreePool(file);
    Print(L"AURORA-LOAD %s %lx handle=%d\r\n", path, status, (UINTN)(image != NULL));
    BOOLEAN pass = allowed ? (status == EFI_SUCCESS && image != NULL)
                           : ((status == EFI_SECURITY_VIOLATION && image != NULL) ||
                              (status == EFI_ACCESS_DENIED && image == NULL));
    if (image != NULL && BS->UnloadImage(image) != EFI_SUCCESS)
        return FALSE;
    return pass;
}

EFI_STATUS efi_main(EFI_HANDLE self, EFI_SYSTEM_TABLE *table) {
    InitializeLib(self, table);
    EFI_LOADED_IMAGE *app = NULL;
    EFI_STATUS status = BS->HandleProtocol(self, &LoadedImageProtocol, (VOID **)&app);
    BOOLEAN pass = FALSE;
    if (status == EFI_SUCCESS && app && app->DeviceHandle &&
        matches(L"SecureBoot", 1) && matches(L"SetupMode", 0)) {
        Print(L"AURORA-LOAD SecureBoot=1 SetupMode=0\r\n");
        pass = check(self, app->DeviceHandle, L"\\EFI\\BOOT\\GOOD.EFI", TRUE) &&
               check(self, app->DeviceHandle, L"\\EFI\\BOOT\\OTHER.EFI", FALSE) &&
               check(self, app->DeviceHandle, L"\\EFI\\BOOT\\GOOD.EFI", TRUE);
    }
    Print(L"AURORA-LOAD %s\r\n", pass ? L"END" : L"FAILED");
    BS->Stall(50000000);
    RT->ResetSystem(EfiResetShutdown, 0, 0, NULL);
    return EFI_ABORTED;
}
