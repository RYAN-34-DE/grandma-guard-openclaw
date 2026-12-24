pub mod proto {
    #[derive(Clone, Debug, Default, PartialEq)]
    pub struct Finding {
        pub r#type: String,
        pub label: String,
        pub count: u32,
        pub confidence: String,
        pub severity: String,
    }
}
