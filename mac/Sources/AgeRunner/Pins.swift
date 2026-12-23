// The pinned age and age-plugin-se releases (mac/pins.json; runner-check checks the two agree). The build checks
// the release binaries against these before signing them into the app; at run time the app
// checks its own code signature, which seals the signed copies.
public enum Pins {
    public static let ageVersion = "v1.4.0"
    public static let ageArchiveSHA256 = "4df1e454ac5385da12332df159e74c1c834cd59aac80dc084d0dcac3a9ce4876"
    public static let ageSHA256 = "07af3c9eb6db71ff3a59ab89a08fa7af08bd80bbf4d8295b1c5fe0a61de2dc81"
    public static let ageKeygenSHA256 = "950cb06b5860ead929d6723d71e9aa126ff6a70f49ed3c7084a1e416dd78f152"

    public static let pluginVersion = "v0.3.0"
    public static let pluginArchiveSHA256 = "c1950c6804d76ba8d7ea28bc935f56dedb6d38c4f99dd57998d3d07027e52df9"
    public static let pluginSHA256 = "7452c47df62ad4c86b25a45a9d68e0aa2fbaa051e839b03eb269a3335486637f"
    public static let pluginLicenseSHA256 = "07cedc73131a60e156927305000c0a4f46d758272b48f3bae90b0656b6a6ae31"
}
