fn render_admin_sidebar_nav(current: AdminSection, lang: UiLanguage) -> String {
    use AdminSection::*;
    let groups: &[(&str, &[AdminSection])] = &[
        (copy(lang, "فضای کاری", "Workspace"), &[Overview, Monitors, Tunnels]),
        (copy(lang, "عملیات", "Operations"), &[ServerHealth, Folders, Notifications, Backups]),
        (copy(lang, "شبکه", "Networking"), &[NetworkControls, SourceIp, Forwarding, Sockets]),
        (copy(lang, "مدیریت", "Administration"), &[Api, Settings, Guide]),
    ];
    let mut html = String::new();
    for (heading, sections) in groups {
        html.push_str(&format!(r#"<div class="admin-nav-group">{heading}</div>"#));
        for &section in *sections {
            let href = admin_section_href(section, lang);
            html.push_str(&sidebar_link(
                &href,
                admin_section_key(section),
                section == current,
                &admin_nav_icon(section),
                admin_section_label(section, lang),
            ));
            match section {
                Overview => html.push_str(&sidebar_link(
                    &format!("{href}#servers"), "servers", false,
                    &shell_icon("M3 4h7v6H3zM14 4h7v6h-7zM8.5 15h7v6h-7zM6.5 10v2.5h11V10M12 12.5V15"),
                    copy(lang, "سرورها", "Servers"),
                )),
                Tunnels => html.push_str(&sidebar_link(
                    &format!("{href}#speed"), "speed", false,
                    &shell_icon("M4 18a9 9 0 1 1 16 0H4ZM12 14l5-5M6 12h1M12 7v1"),
                    copy(lang, "تست سرعت", "Speed tests"),
                )),
                _ => {}
            }
        }
    }
    html
}

fn sidebar_link(url: &str, key: &str, current: bool, icon: &str, label: &str) -> String {
    format!(
        r#"<a href="{url}" data-nav="{key}" title="{label}" class="admin-sidebar__link{active}"{aria}><span class="admin-nav-icon" aria-hidden="true">{icon}</span><span>{label}</span></a>"#,
        url = html_escape(url), label = html_escape(label),
        active = if current { " is-active" } else { "" },
        aria = if current { " aria-current=\"page\"" } else { "" }
    )
}

fn shell_icon(path: &str) -> String {
    format!(r#"<svg aria-hidden="true" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="{path}"/></svg>"#)
}

fn admin_section_key(section: AdminSection) -> &'static str {
    match section { AdminSection::Overview => "overview", _ => section.path().trim_start_matches("/admin/") }
}

fn admin_nav_icon(section: AdminSection) -> String {
    shell_icon(match section {
        AdminSection::Overview => "M3 3h7v10H3zM3 17h7v4H3zM14 3h7v4h-7zM14 11h7v10h-7z",
        AdminSection::Monitors => "M2 12h5l3-8 4 16 3-8h5",
        AdminSection::Tunnels => "M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-2 2M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l2-2",
        AdminSection::Guide => "M3 4h5a4 4 0 0 1 4 4v13a4 4 0 0 0-4-4H3ZM21 4h-5a4 4 0 0 0-4 4v13a4 4 0 0 1 4-4h5Z",
        AdminSection::Folders => "M3 8V6a2 2 0 0 1 2-2h4l2 3h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Zm0 2h18",
        AdminSection::Notifications => "M4 17h16l-2-4V9a6 6 0 0 0-12 0v4ZM10 20a2.5 2.5 0 0 0 4 0M12 3V2",
        AdminSection::ServerHealth => "M3 3h18v7H3ZM3 14h18v7H3ZM6.5 6.5h.01m-.01 11h.01M15 6.5h2M15 17.5h2",
        AdminSection::Backups => "M5 7h14v13H5ZM3 3h18v4H3ZM12 10v7M9 14l3 3 3-3",
        AdminSection::NetworkControls => "M3 6h4m4 0h10M3 12h12m4 0h2M3 18h6m4 0h8M7 4h4v4H7zM15 10h4v4h-4ZM9 16h4v4H9Z",
        AdminSection::SourceIp => "M12 21s7-6 7-12a7 7 0 1 0-14 0c0 6 7 12 7 12ZM9 9a3 3 0 1 0 6 0 3 3 0 0 0-6 0",
        AdminSection::Forwarding => "M4 7h15M15 3l4 4-4 4M20 17H5M9 13l-4 4 4 4",
        AdminSection::Sockets => "M9 3v5M15 3v5M6 8h12v4a6 6 0 0 1-12 0ZM12 18v4",
        AdminSection::Settings => "m10 3 4 0 1 2.5 2 .9 2.4-.6 2 3.5-1.8 2v1.5l1.8 2-2 3.5-2.4-.6-2 .9-1 2.5h-4l-1-2.5-2-.9-2.4.6-2-3.5 1.8-2v-1.5l-1.8-2 2-3.5 2.4.6 2-.9ZM9 12a3 3 0 1 0 6 0 3 3 0 0 0-6 0",
        AdminSection::Reports => "M5 3h14v18H5ZM9 8h6M9 12h6M9 16h4",
        AdminSection::Api => "m7 7-5 5 5 5m10-10 5 5-5 5M14 4l-4 16",
    })
}

fn render_theme_switch(lang: UiLanguage) -> String {
    let title = copy(lang, "تغییر حالت روشن یا تیره", "Switch color theme");
    format!(
        r#"<button type="button" class="ghost shell-icon" data-theme-switch aria-label="{title}" title="{title}" hidden><span class="when-dark">{sun}</span><span class="when-light">{moon}</span></button>"#,
        sun = shell_icon("M8 12a4 4 0 1 0 8 0 4 4 0 0 0-8 0M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5"),
        moon = shell_icon("M20.5 14.5a9 9 0 0 1-11-11 9 9 0 1 0 11 11Z"),
    )
}

fn render_workspace_header(data: &AdminDashboardData, section: AdminSection, lang: UiLanguage) -> String {
    // The search index intentionally contains only labels and identifiers. Never include
    // endpoint details, credentials, raw check JSON or diagnostic output in this index.
    let checks = data.checks.iter()
        .map(|check| (&check.check_id, &check.label, &check.kind))
        .collect::<Vec<_>>();
    let index = serde_json::to_string(&checks).unwrap_or_else(|_| String::from("[]"));
    format!(
        r##"<header class="workspace-topbar">
  <button class="ghost shell-icon" data-toggle-nav aria-controls="workspace-nav" aria-label="{menu}" title="{menu}" hidden>{menu_icon}</button>
  <h2 tabindex="-1" id="section-title">{title}</h2>
  <span data-live-status role="status"></span>
  <div class="workspace-topbar__actions">
    <button class="ghost shell-search-open" type="button" aria-label="{search}" title="{search}" aria-haspopup="dialog" aria-controls="quick-search" aria-keyshortcuts="Control+K Meta+K" data-search-open hidden>
      {lens}<span>{search}</span><kbd dir="ltr">Ctrl K</kbd>
    </button>
    <a class="ghost shell-language" href="{language_href}" lang="{alt_lang}">{language}</a>
    {theme}
    <button class="ghost shell-icon" type="button" aria-label="{guide}" title="{guide}" data-start-tour>{help_icon}</button>
  </div>
</header>
<dialog id="quick-search" class="quick-search" aria-label="{search}" data-search-index="{index}">
  <form method="dialog">
    {lens}<input type="search" role="combobox" aria-expanded="true" aria-autocomplete="list" aria-controls="search-results" aria-label="{search}" placeholder="{placeholder}" autocomplete="off" autocapitalize="off" spellcheck="false">
    <button class="ghost shell-icon" aria-label="{close}">{close_icon}</button>
  </form>
  <div id="search-results" role="listbox" aria-label="{search}"></div>
  <div role="status" class="search-status"></div>
</dialog>"##,
        menu = copy(lang, "باز و بسته کردن فهرست", "Toggle navigation"),
        menu_icon = shell_icon("M3 4h18v16H3ZM9 4v16"),
        title = html_escape(admin_section_label(section, lang)),
        search = copy(lang, "جستجو", "Search"),
        lens = shell_icon("M3 10a7 7 0 1 0 14 0 7 7 0 0 0-14 0M15 15l6 6"),
        language_href = admin_section_href(section, if lang.is_rtl() { UiLanguage::En } else { UiLanguage::Fa }),
        alt_lang = if lang.is_rtl() { "en" } else { "fa" },
        language = if lang.is_rtl() { "English" } else { "فارسی" },
        theme = render_theme_switch(lang),
        guide = copy(lang, "راهنما و آموزش", "Help and tour"),
        help_icon = shell_icon("M2.5 12a9.5 9.5 0 1 0 19 0 9.5 9.5 0 0 0-19 0M9.5 9a2.5 2.5 0 1 1 4 2c-1 .75-1.5 1-1.5 2.5M12 17h.01"),
        index = html_escape(&index),
        placeholder = copy(lang, "بخش‌ها، مانیتورها یا تونل‌ها", "Search pages, monitors or tunnels"),
        close = copy(lang, "بستن", "Close"),
        close_icon = shell_icon("M6 6l12 12M6 18 18 6"),
    )
}

fn admin_section_href(section: AdminSection, lang: UiLanguage) -> String {
    format!("{}?lang={}", section.path(), lang.as_str())
}

fn admin_section_label(section: AdminSection, lang: UiLanguage) -> &'static str {
    match (section, lang) {
        (AdminSection::Overview, UiLanguage::Fa) => "نمای کلی",
        (AdminSection::Overview, _) => "Overview",
        (AdminSection::ServerHealth, UiLanguage::Fa) => "سلامت سرور",
        (AdminSection::ServerHealth, _) => "Server health",
        (AdminSection::Monitors, UiLanguage::Fa) => "مانیتورینگ",
        (AdminSection::Tunnels, UiLanguage::Fa) => "تونل‌ها",
        (AdminSection::Tunnels, _) => "Tunnels",
        (AdminSection::Guide, UiLanguage::Fa) => "راهنما و آموزش",
        (AdminSection::Guide, _) => "Getting started",
        (AdminSection::Monitors, _) => "Monitoring",
        (AdminSection::Folders, UiLanguage::Fa) => "پوشه مانیتور ها",
        (AdminSection::Folders, _) => "Monitor folders",
        (AdminSection::Notifications, UiLanguage::Fa) => "اطلاع رسانی",
        (AdminSection::Notifications, _) => "Notifications",
        (AdminSection::Backups, UiLanguage::Fa) => "بکاپ",
        (AdminSection::Backups, _) => "Backups",
        (AdminSection::Settings, UiLanguage::Fa) => "تنظیمات پنل",
        (AdminSection::Settings, _) => "Settings",
        (AdminSection::NetworkControls, UiLanguage::Fa) => "کنترل شبکه",
        (AdminSection::NetworkControls, _) => "Network controls",
        (AdminSection::SourceIp, UiLanguage::Fa) => "ایپی مبدا",
        (AdminSection::SourceIp, _) => "Source IP",
        (AdminSection::Forwarding, UiLanguage::Fa) => "پورت فورواردینگ",
        (AdminSection::Forwarding, _) => "Port forwarding",
        (AdminSection::Sockets, UiLanguage::Fa) => "پورت/سوکت ها",
        (AdminSection::Sockets, _) => "Ports and sockets",
        (AdminSection::Api, UiLanguage::Fa) => "مستندات API",
        (AdminSection::Api, _) => "API reference",
        (AdminSection::Reports, UiLanguage::Fa) => "گزارش‌ها",
        (AdminSection::Reports, _) => "Reports",
    }
}

