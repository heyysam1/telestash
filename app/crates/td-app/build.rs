fn main() {
    slint_build::compile("ui/main.slint").expect("Slint UI compile failed");
    // Windows: embed the circle logo into the .exe so the
    // taskbar, Explorer and shortcuts show it at standard size.
    #[cfg(windows)]
    {
        let mut res = winres::WindowsResource::new();
        res.set_icon("../../../assets/logo.ico");
        res.compile().expect("Windows icon embed failed");
    }
}
