//! The Start Menu and Desktop shortcuts, through the shell's `IShellLinkW`.
//! A hidden PowerShell child is one of the dropper patterns Defender flags.

use std::{
   ffi::{
      OsStr,
      OsString,
      c_void,
   },
   fs,
   os::windows::ffi::{
      OsStrExt as _,
      OsStringExt as _,
   },
   path::{
      Path,
      PathBuf,
   },
   ptr,
   slice,
};

#[repr(C)]
struct Guid(u32, u16, u16, [u8; 8]);

impl Guid {
   #[expect(
      clippy::cast_possible_truncation,
      reason = "splits the u128 into its fields"
   )]
   const fn new(value: u128) -> Self {
      Self(
         (value >> 96) as u32,
         (value >> 80) as u16,
         (value >> 64) as u16,
         (value as u64).to_be_bytes(),
      )
   }
}

const FOLDER_PROGRAMS: Guid = Guid::new(0xA77F_5D77_2E2B_44C3_A6A2_ABA6_0105_4A51);
const FOLDER_DESKTOP: Guid = Guid::new(0xB4BF_CC3A_DB2C_424C_B029_7FE9_9A87_C641);
const SHELL_LINK: Guid = Guid::new(0x0002_1401_0000_0000_C000_0000_0000_0046);
const ISHELL_LINK_W: Guid = Guid::new(0x0002_14F9_0000_0000_C000_0000_0000_0046);
const IPERSIST_FILE: Guid = Guid::new(0x0000_010B_0000_0000_C000_0000_0000_0046);
const IPROPERTY_STORE: Guid = Guid::new(0x886D_8EEB_8CF2_4446_8D02_CDBA_1DBD_CF99);

/// The taskbar identity shared by the launcher shortcuts and the loader
/// inside Discord (`crates/loader/src/lib.rs` sets the same string on the
/// Discord process). Windows groups a pinned shortcut with a running window
/// only when both carry the same AppUserModelID, and without one the pinned
/// Sunbird icon and the running Discord window show as two taskbar buttons.
const APP_USER_MODEL_ID: &str = "Sunbird.DiscordPhoenix";

/// `PKEY_AppUserModel_ID` (`{9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}, 5`).
#[expect(dead_code, reason = "Windows reads these fields through the IPropertyStore pointer")]
struct PropertyKey {
   fmtid: Guid,
   pid:   u32,
}

const APP_USER_MODEL_ID_KEY: PropertyKey = PropertyKey {
   fmtid: Guid::new(0x9F4C_2855_9F79_4B39_A8D0_E1D4_2DE1_D5F3),
   pid:   5,
};

/// A `PROPVARIANT` holding a `VT_LPWSTR` (31).
#[repr(C)]
struct PropVariant {
   vt:        u16,
   reserved1: u16,
   reserved2: u16,
   reserved3: u16,
   value:     *const u16,
}

const VT_LPWSTR: u16 = 31;
const STGM_READWRITE: u32 = 2;

const APARTMENT_THREADED: u32 = 2;
const INPROC_SERVER: u32 = 1;

type SetText = unsafe extern "system" fn(*mut c_void, *const u16) -> i32;

/// `IShellLinkW`'s vtable, with the slots it does not call left as padding.
#[repr(C)]
struct ShellLink {
   query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
   _add_ref:        usize,
   release:         unsafe extern "system" fn(*mut c_void) -> u32,
   _ids:            [usize; 4],
   set_description: SetText,
   _working_dir:    [usize; 3],
   set_arguments:   SetText,
   _hotkey_show:    [usize; 5],
   set_icon:        unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32,
   _relative:       [usize; 2],
   set_path:        SetText,
}

/// `IPersistFile`'s vtable up to `Save`.
#[repr(C)]
struct PersistFile {
   _unknown: [usize; 5],
   load:     unsafe extern "system" fn(*mut c_void, *const u16, u32) -> i32,
   save:     unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32,
}

/// `IPropertyStore`'s vtable, with the slots it does not call left as padding.
#[repr(C)]
struct PropertyStore {
   query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
   _add_ref:        usize,
   release:         unsafe extern "system" fn(*mut c_void) -> u32,
   _get:            [usize; 3],
   set_value:       unsafe extern "system" fn(
      *mut c_void,
      *const PropertyKey,
      *const PropVariant,
   ) -> i32,
   commit:          unsafe extern "system" fn(*mut c_void) -> i32,
}

#[link(name = "ole32")]
unsafe extern "system" {
   fn CoInitializeEx(reserved: *mut c_void, model: u32) -> i32;
   fn CoCreateInstance(
      class: *const Guid,
      outer: *mut c_void,
      context: u32,
      interface: *const Guid,
      out: *mut *mut c_void,
   ) -> i32;
   fn CoTaskMemFree(ptr: *mut c_void);
}

#[link(name = "shell32")]
unsafe extern "system" {
   fn SHGetKnownFolderPath(
      folder: *const Guid,
      flags: u32,
      token: *mut c_void,
      path: *mut *mut u16,
   ) -> i32;
}

/// A COM object, released on drop. Every interface's vtable starts with
/// `IUnknown`, so `release` is always the third slot.
struct Com(*mut c_void);

impl Com {
   fn vtable<T>(&self) -> &T {
      // SAFETY: a COM object starts with a pointer to its vtable.
      unsafe { &**self.0.cast::<*const T>() }
   }
}

impl Drop for Com {
   fn drop(&mut self) {
      // SAFETY: the object is live and this guard holds its reference.
      unsafe { (self.vtable::<ShellLink>().release)(self.0) };
   }
}

fn check(result: i32, call: &str) -> misstep::Result<()> {
   if result < 0 {
      misstep::bail!("{call} failed ({result:#x})");
   }
   Ok(())
}

fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
   text.as_ref().encode_wide().chain([0]).collect()
}

/// A known folder's path, which follows a OneDrive-redirected desktop.
fn known_folder(id: &Guid) -> misstep::Result<PathBuf> {
   let mut raw = ptr::null_mut::<u16>();
   // SAFETY: `raw` receives a CoTaskMem string, freed below.
   check(
      unsafe { SHGetKnownFolderPath(id, 0, ptr::null_mut(), &raw mut raw) },
      "SHGetKnownFolderPath",
   )?;
   // SAFETY: the call succeeded, so `raw` is a NUL-terminated string.
   let path = unsafe {
      let mut len = 0;
      while *raw.add(len) != 0 {
         len += 1;
      }
      OsString::from_wide(slice::from_raw_parts(raw, len))
   };
   // SAFETY: allocated by `SHGetKnownFolderPath`.
   unsafe { CoTaskMemFree(raw.cast()) };
   Ok(path.into())
}

/// Sets `APP_USER_MODEL_ID` on `link` through its `IPropertyStore`.
fn set_app_id(link: &Com) -> misstep::Result<()> {
   let mut raw = ptr::null_mut();
   // SAFETY: a live `IShellLinkW`.
   check(
      unsafe {
         (link.vtable::<ShellLink>().query_interface)(
            link.0,
            &IPROPERTY_STORE,
            &raw mut raw,
         )
      },
      "QueryInterface",
   )?;
   let store = Com(raw);
   let value = wide(APP_USER_MODEL_ID);
   let variant = PropVariant {
      vt:        VT_LPWSTR,
      reserved1: 0,
      reserved2: 0,
      reserved3: 0,
      value:     value.as_ptr(),
   };
   // SAFETY: a live `IPropertyStore` and a NUL-terminated string that
   // outlives the call; the store copies the value on `SetValue`.
   unsafe {
      check(
         (store.vtable::<PropertyStore>().set_value)(
            store.0,
            &APP_USER_MODEL_ID_KEY,
            &variant,
         ),
         "SetValue",
      )?;
      check(
         (store.vtable::<PropertyStore>().commit)(store.0),
         "Commit",
      )?;
   }
   Ok(())
}

/// Loads an existing shortcut, stamps it with `APP_USER_MODEL_ID`, and
/// saves it back, so shortcuts made before this fix group with Discord
/// without being recreated (a shortcut the user deleted stays deleted).
fn stamp_existing(shortcut: &Path) -> misstep::Result<()> {
   let mut raw = ptr::null_mut();
   // SAFETY: COM is initialized on this thread.
   check(
      unsafe {
         CoCreateInstance(
            &SHELL_LINK,
            ptr::null_mut(),
            INPROC_SERVER,
            &ISHELL_LINK_W,
            &raw mut raw,
         )
      },
      "CoCreateInstance",
   )?;
   let link = Com(raw);
   let mut raw = ptr::null_mut();
   // SAFETY: a live `IShellLinkW`.
   check(
      unsafe {
         (link.vtable::<ShellLink>().query_interface)(link.0, &IPERSIST_FILE, &raw mut raw)
      },
      "QueryInterface",
   )?;
   let file = Com(raw);
   let path = wide(shortcut);
   // SAFETY: a live `IPersistFile` and a NUL-terminated path.
   check(
      unsafe {
         (file.vtable::<PersistFile>().load)(file.0, path.as_ptr(), STGM_READWRITE)
      },
      "Load",
   )?;
   set_app_id(&link)?;
   // SAFETY: a live `IPersistFile` and a NUL-terminated path.
   check(
      unsafe { (file.vtable::<PersistFile>().save)(file.0, path.as_ptr(), 1) },
      "Save",
   )
}

fn create(
   shortcut: &Path,
   target: &Path,
   args: &str,
   description: &str,
   icon: &Path,
) -> misstep::Result<()> {
   let mut raw = ptr::null_mut();
   // SAFETY: COM is initialized on this thread.
   check(
      unsafe {
         CoCreateInstance(
            &SHELL_LINK,
            ptr::null_mut(),
            INPROC_SERVER,
            &ISHELL_LINK_W,
            &raw mut raw,
         )
      },
      "CoCreateInstance",
   )?;
   let link = Com(raw);
   let shell = link.vtable::<ShellLink>();
   let (target, args, description, icon) =
      (wide(target), wide(args), wide(description), wide(icon));
   // SAFETY: a live `IShellLinkW` and NUL-terminated strings.
   unsafe {
      check((shell.set_path)(link.0, target.as_ptr()), "SetPath")?;
      check((shell.set_arguments)(link.0, args.as_ptr()), "SetArguments")?;
      check(
         (shell.set_description)(link.0, description.as_ptr()),
         "SetDescription",
      )?;
      check(
         (shell.set_icon)(link.0, icon.as_ptr(), 0),
         "SetIconLocation",
      )?;
   }
   let mut raw = ptr::null_mut();
   // SAFETY: a live `IShellLinkW`.
   check(
      unsafe { (shell.query_interface)(link.0, &IPERSIST_FILE, &raw mut raw) },
      "QueryInterface",
   )?;
   let file = Com(raw);
   set_app_id(&link)?;
   let shortcut = wide(shortcut);
   // SAFETY: a live `IPersistFile` and a NUL-terminated path.
   check(
      unsafe { (file.vtable::<PersistFile>().save)(file.0, shortcut.as_ptr(), 1) },
      "Save",
   )
}

/// The Start Menu and Desktop shortcuts, and a Start Menu one for access gate
/// only, for when the runtime crashes on a Discord build it doesn't know yet.
/// Adds them when missing, or removes them.
pub fn sync(local: &Path, launcher: &Path, remove: bool) -> misstep::Result<()> {
   let programs = known_folder(&FOLDER_PROGRAMS)?;
   let desktop = known_folder(&FOLDER_DESKTOP)?;
   let links = [
      (programs.join("Sunbird.lnk"), "", "Discord with Sunbird"),
      (desktop.join("Sunbird.lnk"), "", "Discord with Sunbird"),
      (
         programs.join("Sunbird (access gate only).lnk"),
         "--no-runtime",
         "Discord past the access gate, without plugins",
      ),
   ];
   if remove {
      for (lnk, ..) in &links {
         let _ = fs::remove_file(lnk);
      }
      return Ok(());
   }
   // SAFETY: the launcher's only thread, which never initializes COM another
   // way. It stays initialized until the process exits.
   check(
      unsafe { CoInitializeEx(ptr::null_mut(), APARTMENT_THREADED) },
      "CoInitializeEx",
   )?;
   let icon = local.join(r"DiscordPhoenix\app\Discord.exe");
   for (lnk, args, description) in &links {
      if lnk.exists() {
         // A shortcut made before the AppUserModelID fix still points at
         // the launcher, so stamping it is enough; recreating it would
         // also resurrect one the user deleted on purpose.
         stamp_existing(lnk)?;
      } else {
         create(lnk, launcher, args, description, &icon)?;
      }
   }
   Ok(())
}
