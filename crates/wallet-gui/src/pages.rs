//! Screen composition. All actions go through `GuiApp` so the subprocess
//! boundary stays in one place.
use crate::app::{GuiApp, NodeKind, OpenMode, Page, ReceiveFilter, atom_text};
use crate::backend::{self, AddressKind, Network, PoolMode};
use crate::state::Appearance;
use crate::{compact, theme};
use eframe::egui::{self, Vec2};
use zeroize::Zeroize;

pub(crate) fn onboard_form(app: &mut GuiApp, ui: &mut egui::Ui, short: bool) {
    use OpenMode::{Create, Open, Recover};
    ui.spacing_mut().item_spacing.y = if short { 4.0 } else { 6.0 };
    match app.open_mode {
        Create => {
            if !short {
                ui.label(theme::caption(
                    "Choose where to store your encrypted wallet.",
                ));
            }
            folder_field(ui, "Wallet folder", &mut app.form_dir, true);
            ui.label(theme::caption("Wallet name"));
            theme::field(ui, &mut app.form_name, "primary");
            ui.label(theme::caption("Use a password with 12 to 1024 bytes."));
            ui.columns(2, |columns| {
                columns[0].label(theme::caption("Password"));
                password_entry(app, &mut columns[0], "Choose a password");
                columns[1].label(theme::caption("Confirm password"));
                password_confirm(app, &mut columns[1], "Repeat the password");
            });
            ui.checkbox(&mut app.reveal, "Show passwords");
            ui.add_space(6.0);
            if ui
                .add(setup_button(ui, "Create encrypted wallet", true))
                .clicked()
            {
                app.create_wallet();
            }
        }
        Open | Recover => {
            let recovery = app.open_mode == Recover;
            let last_step = if recovery { 2 } else { 1 };
            let step = app.setup_step;
            if short {
                ui.label(theme::caption(match (recovery, step) {
                    (_, 0) => "Files",
                    (true, 1) => "Recovery destination",
                    _ => "Passwords",
                }));
            }
            if !short || (step == 0 && !app.setup_manual) {
                let (directory, name) = if recovery {
                    (&mut app.form_recover_source, &mut app.form_backup_name)
                } else {
                    (&mut app.form_dir, &mut app.form_name)
                };
                let title = if recovery {
                    "Choose backup file…"
                } else {
                    "Choose wallet file…"
                };
                if ui.add(setup_button(ui, title, false)).clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .set_title(title)
                        .add_filter("Monario wallet files", &["monw"])
                        .pick_file()
                {
                    match crate::onboarding_files::wallet_selection(&path) {
                        Ok((folder, selected)) => {
                            if *directory != folder || *name != selected {
                                *directory = folder;
                                *name = selected;
                                app.form_wallet_id.clear();
                                app.form_revision = "0".into();
                                if !recovery
                                    && let Some(saved) = &app.state.wallet
                                    && saved.network == app.form_network
                                    && saved.directory == *directory
                                    && saved.name == *name
                                {
                                    app.form_wallet_id.clone_from(&saved.wallet_id);
                                    app.form_revision = saved.revision.to_string();
                                }
                            }
                        }
                        Err(error) => app.error(error),
                    }
                }
                let (directory, name) = if recovery {
                    (&app.form_recover_source, &app.form_backup_name)
                } else {
                    (&app.form_dir, &app.form_name)
                };
                if !directory.is_empty() && !name.is_empty() {
                    ui.label(format!("{name}.monw"));
                    let label = egui::Label::new(theme::caption(directory));
                    if short {
                        ui.add(label.truncate()).on_hover_text(directory);
                    } else {
                        ui.add(label.wrap());
                    }
                }
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    let title = if recovery {
                        "Load recovery receipt…"
                    } else {
                        "Load wallet receipt…"
                    };
                    if ui.add(setup_button(ui, title, false)).clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .set_title(title)
                            .add_filter("Receipt text files", &["txt"])
                            .pick_file()
                    {
                        match crate::onboarding_files::read_receipt(&path, app.form_network) {
                            Ok((id, revision)) => {
                                app.form_wallet_id = id;
                                app.form_revision = revision.to_string();
                            }
                            Err(error) => app.error(error),
                        }
                    }
                    if !app.form_wallet_id.is_empty() {
                        ui.label(theme::caption(&format!(
                            "Receipt revision {}",
                            app.form_revision
                        )));
                    }
                });
            }
            if !short {
                ui.collapsing("Enter file or receipt details manually", |ui| {
                    setup_manual(app, ui, recovery);
                });
            } else if step == 0 {
                if app.setup_manual {
                    setup_manual(app, ui, recovery);
                }
                let label = if app.setup_manual {
                    "Use file pickers"
                } else {
                    "Enter details manually"
                };
                if ui.add(setup_button(ui, label, false)).clicked() {
                    app.setup_manual = !app.setup_manual;
                }
            }
            if recovery && (!short || step == 1) {
                folder_field(ui, "New wallet folder", &mut app.form_dir, true);
                ui.label(theme::caption("New wallet name"));
                theme::field(ui, &mut app.form_new_name, "restored");
            }
            if short && step < last_step {
                let next = if recovery && step == 0 {
                    "Next: destination"
                } else {
                    "Next: password"
                };
                ui.horizontal_wrapped(|ui| {
                    if step > 0 && ui.add(setup_button(ui, "Back", false)).clicked() {
                        app.setup_step -= 1;
                    }
                    if ui.add(setup_button(ui, next, true)).clicked() {
                        app.setup_manual = false;
                        app.setup_step += 1;
                    }
                });
                return;
            }
            ui.add_space(4.0);
            if recovery {
                password_label(ui, "Backup password", &mut app.reveal);
                password_entry(app, ui, "Backup password");
                ui.columns(2, |columns| {
                    columns[0].label(theme::caption("New password"));
                    new_password_entry(app, &mut columns[0], "New wallet password");
                    columns[1].label(theme::caption("Confirm new password"));
                    password_confirm(app, &mut columns[1], "Repeat the new password");
                });
            } else {
                password_label(ui, "Password", &mut app.reveal);
                password_entry(app, ui, "Wallet password");
            }
            ui.add_space(6.0);
            let ready = !app.form_dir.trim().is_empty() && !app.form_wallet_id.trim().is_empty();
            ui.horizontal_wrapped(|ui| {
                if short && ui.add(setup_button(ui, "Back", false)).clicked() {
                    app.setup_step -= 1;
                }
                if recovery {
                    if ui
                        .add_enabled(ready, setup_button(ui, "Recover wallet", true))
                        .clicked()
                    {
                        app.recover_wallet();
                    }
                } else if ui
                    .add_enabled(ready, setup_button(ui, "Unlock wallet", true))
                    .clicked()
                {
                    app.open_wallet();
                }
            });
        }
    }
}

fn setup_manual(app: &mut GuiApp, ui: &mut egui::Ui, recovery: bool) {
    ui.columns(2, |columns| {
        {
            let ui = &mut columns[0];
            if recovery {
                ui.label(theme::caption(
                    "Backup folder (blank uses the wallet folder)",
                ));
                theme::field(ui, &mut app.form_recover_source, "Backup folder");
                ui.label(theme::caption("Backup name"));
                theme::field(ui, &mut app.form_backup_name, "snapshot");
            } else {
                ui.label(theme::caption("Wallet folder"));
                theme::field(ui, &mut app.form_dir, "Wallet folder");
                ui.label(theme::caption("Wallet name"));
                theme::field(ui, &mut app.form_name, "primary");
            }
        }
        let ui = &mut columns[1];
        ui.label(theme::caption("Wallet ID from your receipt"));
        theme::field(ui, &mut app.form_wallet_id, "32 lowercase hex characters");
        ui.label(theme::caption("Receipt revision"));
        theme::field(ui, &mut app.form_revision, "0");
    });
}

fn setup_button(ui: &egui::Ui, title: &str, primary: bool) -> egui::Button<'static> {
    let button = if primary {
        theme::button_primary(title)
    } else {
        theme::button_secondary(title)
    };
    button.min_size(Vec2::splat(ui.spacing().interact_size.y))
}

fn password_label(ui: &mut egui::Ui, label: &str, reveal: &mut bool) {
    ui.horizontal_wrapped(|ui| {
        ui.label(theme::caption(label));
        ui.checkbox(reveal, "Show passwords");
    });
}

fn folder_field(ui: &mut egui::Ui, label: &str, folder: &mut String, wallet_subfolder: bool) {
    ui.label(theme::caption(label));
    ui.horizontal(|ui| {
        if ui.add(setup_button(ui, "Browse…", false)).clicked()
            && let Some(path) = rfd::FileDialog::new().set_title(label).pick_folder()
        {
            let path = if wallet_subfolder {
                path.join("Monario Wallets")
            } else {
                path
            };
            if let Some(text) = path.to_str() {
                *folder = text.to_owned();
            }
        }
        theme::field(ui, folder, "No folder selected");
    });
}

fn save_receipt(ui: &mut egui::Ui, receipt: &str, file_name: &str) -> Option<Result<(), String>> {
    if !ui.add(theme::button_secondary("Save receipt…")).clicked() {
        return None;
    }
    rfd::FileDialog::new()
        .set_title("Save Monario receipt")
        .set_file_name(file_name)
        .add_filter("Receipt text file", &["txt"])
        .save_file()
        .map(|path| crate::onboarding_files::save_receipt(&path, receipt))
}

const MAX_LABEL_FILE_BYTES: u64 = 256 * 1024;

fn encode_labels(labels: &std::collections::BTreeMap<String, String>) -> Result<Vec<u8>, String> {
    serde_json::to_vec_pretty(&serde_json::json!({
        "version": 1,
        "labels": labels,
    }))
    .map_err(|_| "cannot encode address labels".to_string())
}

fn decode_labels(bytes: &[u8]) -> Result<std::collections::BTreeMap<String, String>, String> {
    if bytes.len() as u64 > MAX_LABEL_FILE_BYTES {
        return Err("address labels file is too large".into());
    }
    let document: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| "address labels file is not valid JSON")?;
    if document.get("version").and_then(|v| v.as_u64()) != Some(1) {
        return Err("address labels file has an unsupported version".into());
    }
    let entries = document
        .get("labels")
        .and_then(|v| v.as_object())
        .ok_or("address labels file has no labels object")?;
    let mut labels = std::collections::BTreeMap::new();
    for (address, label) in entries {
        let Some(label) = label.as_str() else {
            return Err("address labels must be strings".into());
        };
        if address.is_empty() || address.len() > 160 || label.len() > 64 {
            return Err("address labels exceed the supported bounds".into());
        }
        labels.insert(address.clone(), label.to_owned());
        if labels.len() > 200 {
            return Err("address labels file has too many entries".into());
        }
    }
    Ok(labels)
}

fn export_labels(app: &mut GuiApp) {
    let Some(path) = rfd::FileDialog::new()
        .set_title("Export Monario address labels")
        .set_file_name("monario-address-labels.json")
        .add_filter("JSON", &["json"])
        .save_file()
    else {
        return;
    };
    let bytes = match encode_labels(&app.state.address_labels) {
        Ok(bytes) => bytes,
        Err(error) => {
            app.error(error);
            return;
        }
    };
    match std::fs::write(&path, bytes) {
        Ok(()) => app.success("Address labels exported."),
        Err(error) => app.error(format!("cannot write address labels: {error}")),
    }
}

fn import_labels(app: &mut GuiApp) {
    let Some(path) = rfd::FileDialog::new()
        .set_title("Import Monario address labels")
        .add_filter("JSON", &["json"])
        .pick_file()
    else {
        return;
    };
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) => {
            app.error(format!("cannot inspect address labels: {error}"));
            return;
        }
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        app.error("address labels must be a regular file");
        return;
    }
    if metadata.len() > MAX_LABEL_FILE_BYTES {
        app.error("address labels file is too large");
        return;
    }
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => {
            app.error(format!("cannot read address labels: {error}"));
            return;
        }
    };
    let imported = match decode_labels(&bytes) {
        Ok(labels) => labels,
        Err(error) => {
            app.error(error);
            return;
        }
    };
    for (address, label) in imported {
        if label.trim().is_empty() {
            app.state.address_labels.remove(&address);
        } else {
            app.state.address_labels.insert(address, label);
        }
    }
    while app.state.address_labels.len() > 200 {
        let Some(oldest) = app.state.address_labels.keys().next().cloned() else {
            break;
        };
        app.state.address_labels.remove(&oldest);
    }
    app.persist();
    app.success("Address labels imported.");
}

fn password_entry(app: &mut GuiApp, ui: &mut egui::Ui, hint: &str) {
    if app.reveal {
        theme::field(ui, &mut app.password, hint);
    } else {
        theme::password_field(ui, &mut app.password, hint);
    }
}

fn password_confirm(app: &mut GuiApp, ui: &mut egui::Ui, hint: &str) {
    if app.reveal {
        theme::field(ui, &mut app.confirm, hint);
    } else {
        theme::password_field(ui, &mut app.confirm, hint);
    }
}

fn new_password_entry(app: &mut GuiApp, ui: &mut egui::Ui, hint: &str) {
    if app.reveal {
        theme::field(ui, &mut app.new_password, hint);
    } else {
        theme::password_field(ui, &mut app.new_password, hint);
    }
}

fn page_header(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    if !compact::is_active(ui) {
        ui.label(theme::title(title));
        ui.label(theme::subtitle(subtitle));
        ui.add_space(14.0);
    }
}

fn card(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    theme::card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        add(ui);
    });
    ui.add_space(12.0);
}

fn spendable_rows(
    ui: &mut egui::Ui,
    id: &'static str,
    len: usize,
    render: impl FnOnce(&mut egui::Ui, std::ops::Range<usize>),
) {
    if compact::is_active(ui) {
        let range = compact::list(ui, id, len, 3);
        render(ui, range);
    } else {
        let row_height = (ui.spacing().interact_size.y + ui.spacing().item_spacing.y).max(24.0);
        egui::ScrollArea::vertical().max_height(360.0).show_rows(
            ui,
            row_height,
            len,
            |ui, range| render(ui, range),
        );
    }
}

fn section_card(ui: &mut egui::Ui, tab: &str, add: impl FnOnce(&mut egui::Ui)) {
    if compact::includes(ui, tab) {
        card(ui, add);
    }
}

impl GuiApp {
    pub(crate) fn overview(&mut self, ui: &mut egui::Ui) {
        page_header(ui, "Wallet", "Your balances and recent activity.");

        let address = self.addresses.first().cloned();
        let node_running = self.node.is_some();
        let balance_scanning = self.balance_scan_inflight || self.inputs_scan_inflight;
        let scan_configured = self.state.source.validate().is_ok();
        let live = self.live_chain_now();
        let scanned = self.scanned_height();
        let balance = std::mem::take(&mut self.balance);

        let mut copy: Option<String> = None;
        let mut go_node = false;
        let mut go_receive = false;
        let mut stop = false;
        let mut payment_page = None;

        let mut balance_panel = |ui: &mut egui::Ui, go_node: &mut bool| {
            if !compact::includes(ui, "Balance") {
                return;
            }
            theme::balance_card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(theme::section("Total wallet balance"));
            if let Some(balance) = &balance {
                ui.label(theme::amount(&format!("{} MONAR", backend::format_monar(balance.total_funds()))));
                theme::key_value(ui, "Available now", &atom_text(balance.total()));
                ui.add_space(6.0);
                ui.columns(2, |columns| {
                    theme::inset(&columns[0]).show(&mut columns[0], |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(theme::caption("Transparent"));
                        ui.label(theme::subtitle(&atom_text(balance.transparent)));
                    });
                    theme::inset(&columns[1]).show(&mut columns[1], |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(theme::caption("Private"));
                        ui.label(theme::subtitle(&atom_text(balance.private)));
                    });
                });
                if balance.immature > 0 {
                    theme::key_value(ui, "Maturing rewards", &atom_text(balance.immature));
                    ui.label(theme::caption("Spendable after maturity."));
                }
                ui.label(theme::caption(&format!(
                    "Block {} · {}",
                    balance.height,
                    GuiApp::short(&balance.tip)
                )));
            } else {
                ui.label(theme::amount("— MONAR"));
                ui.label(theme::caption(if scan_configured {
                    if balance_scanning {
                        "Scanning the locally validated chain for your balance…"
                    } else {
                        "Balance appears automatically after the wallet validates the chain."
                    }
                } else {
                    "Connect a validated chain source to see your balance. You can create receive addresses offline."
                }));
            }
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui.add(theme::button_primary("Send")).clicked() {
                    payment_page = Some(Page::Send);
                }
                if ui.add(theme::button_secondary("Receive")).clicked() {
                    payment_page = Some(Page::Receive);
                }
                if !scan_configured && ui.add(theme::button_secondary("Set up balance scanning")).clicked() {
                    *go_node = true;
                }
            });
            });
            ui.add_space(12.0);
        };

        let mut receive = |ui: &mut egui::Ui| {
            section_card(ui, "Receive", |ui| {
                ui.label(theme::section("Receive"));
                if let Some(address) = &address {
                    ui.label(theme::caption(if address.kind == "private" {
                        "Latest private address"
                    } else {
                        "Latest transparent address"
                    }));
                    ui.add(egui::Label::new(theme::mono(&address.address)).wrap());
                    if ui.add(theme::button_secondary("Copy address")).clicked() {
                        copy = Some(address.address.clone());
                    }
                } else {
                    ui.label(theme::caption(
                        "Create a transparent address to receive MONAR.",
                    ));
                }
                if ui
                    .add(theme::button_secondary("Manage addresses"))
                    .clicked()
                {
                    go_receive = true;
                }
            });
        };
        let mut node = |ui: &mut egui::Ui, go_node: &mut bool| {
            section_card(ui, "Local node", |ui| {
                ui.label(theme::section("Local node"));
                ui.label(theme::subtitle(if node_running {
                    "Running"
                } else if self.state.node.is_some() {
                    "Stopped"
                } else {
                    "Setup required"
                }));
                if node_running {
                    let (height, peers) = GuiApp::chain_readout(true, live.as_ref());
                    theme::key_value(ui, "Local height", &height);
                    theme::key_value(ui, "Connected peers", &peers);
                    theme::key_value(
                        ui,
                        "Peer-reported height",
                        &live
                            .as_ref()
                            .and_then(|chain| chain.peer_height)
                            .map(|height| height.to_string())
                            .unwrap_or_else(|| {
                                if node_running && live.is_none() {
                                    "available after local validation".into()
                                } else {
                                    "not advertised".into()
                                }
                            }),
                    );
                } else {
                    ui.label(theme::caption(
                        if self.state.node.is_some() && self.state.node_auto_start {
                            "Starts after unlock once the chain database is ready. Testnet uses signed peers; other networks need pinned peers."
                        } else if self.state.node.is_some() {
                            "Start the configured node from Node settings."
                        } else {
                            "Set up a local node and pinned peers in Node settings."
                        },
                    ));
                }
                if let Some(height) = scanned {
                    theme::key_value(ui, "Last validated scan height", &height.to_string());
                }
                if ui
                    .add(theme::button_secondary("Open node settings"))
                    .clicked()
                {
                    *go_node = true;
                }
                if node_running && ui.add(theme::button_danger(ui, "Stop node")).clicked() {
                    stop = true;
                }
            });
        };
        let activity = |ui: &mut egui::Ui| {
            section_card(ui, "Activity", |ui| {
                ui.label(theme::section("Recent activity"));
                if self.activity.is_empty() {
                    ui.label(theme::caption("No wallet activity in this session."));
                }
                for (index, entry) in self.activity.iter().rev().take(6).enumerate() {
                    if index > 0 {
                        theme::divider(ui);
                    }
                    ui.label(theme::caption(entry));
                }
            });
        };
        if !compact::is_active(ui) && ui.available_width() >= 820.0 {
            let usable_width = ui.available_width() - ui.spacing().item_spacing.x;
            let primary_width = usable_width * 0.6;
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(primary_width, 0.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_max_width(primary_width);
                        balance_panel(ui, &mut go_node);
                        activity(ui);
                    },
                );
                ui.allocate_ui_with_layout(
                    Vec2::new(usable_width - primary_width, 0.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_max_width(usable_width - primary_width);
                        receive(ui);
                        node(ui, &mut go_node);
                    },
                );
            });
        } else {
            balance_panel(ui, &mut go_node);
            receive(ui);
            node(ui, &mut go_node);
            activity(ui);
        }

        self.balance = balance;
        if let Some(text) = copy {
            ui.ctx().copy_text(text);
            self.success("Address copied to the clipboard.");
        }
        if stop {
            self.stop_node();
        }

        if go_node {
            self.page = Page::Node;
        } else if go_receive {
            self.page = Page::Receive;
        } else if let Some(page) = payment_page {
            self.page = page;
        }
    }

    pub(crate) fn send(&mut self, ui: &mut egui::Ui) {
        self.reconcile_send_scope();
        page_header(
            ui,
            "Send MONAR",
            "Send to any transparent or private address.",
        );

        let busy = self.is_busy();
        let mut chosen = self.send_mode;
        let transparent_balance = self.balance.as_ref().map_or(0, |b| b.transparent);
        let private_balance = self.balance.as_ref().map_or(0, |b| b.private);
        let immature_balance = self.balance.as_ref().map_or(0, |b| b.immature);
        let balance_loaded = self.balance.is_some();
        let scan_configured = self.state.source.validate().is_ok();
        #[cfg(feature = "pq-testnet")]
        let pq_testnet = crate::state::source_uses_pq_testnet(&self.state.source) == Ok(true);
        #[cfg(not(feature = "pq-testnet"))]
        let pq_testnet = false;
        let pq_shielded = pq_testnet && crate::state::source_is_shielded(&self.state.source);
        if pq_testnet && !pq_shielded {
            chosen = backend::FundingPool::Transparent;
        }
        let mode = chosen;
        let spend_height = if pq_testnet {
            self.balance
                .as_ref()
                .filter(|balance| balance.profile == self.state.source.profile)
                .map(|balance| balance.height)
        } else {
            self.inputs_height
        };

        let coins = std::mem::take(&mut self.coins);
        let notes = self.private_notes.clone();
        let inputs_height = self.inputs_height;
        let construct = self.construct.as_ref().map(|construct| {
            (
                construct.funding,
                construct.transaction_id.clone(),
                construct.fee_atoms,
                construct.change_atoms,
                construct.expiry_height,
            )
        });
        let has_construct = construct.is_some();
        let restore_auto_selection = std::cell::Cell::new(false);
        let mut amount_changed = false;
        let mut fee_changed = false;
        let mut submit_send = false;
        let node_can_send = self.node.is_some() && self.target().is_ok();

        let mut funding = |app: &mut Self, ui: &mut egui::Ui| {
            section_card(ui, "Funds", |ui| {
                ui.label(theme::section("Balance"));
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    for option in [
                        backend::FundingPool::Transparent,
                        backend::FundingPool::Shielded,
                    ] {
                        let atoms = match option {
                            backend::FundingPool::Transparent => Some(transparent_balance),
                            backend::FundingPool::Shielded => Some(private_balance),
                        };
                        let label = atoms.map_or_else(
                            || option.label().to_owned(),
                            |atoms| {
                                format!(
                                    "{} · {} MONAR",
                                    option.label(),
                                    backend::format_monar(atoms)
                                )
                            },
                        );
                        if ui
                            .add_enabled_ui(!busy, |ui| {
                                ui.add_enabled_ui(
                                    !pq_testnet
                                        || pq_shielded
                                        || option == backend::FundingPool::Transparent,
                                    |ui| {
                                        ui.selectable_label(
                                            chosen == option,
                                            egui::RichText::new(label).size(16.0),
                                        )
                                    },
                                )
                                .inner
                            })
                            .inner
                            .clicked()
                        {
                            chosen = option;
                        }
                    }
                });
                if immature_balance > 0 {
                    ui.add_space(4.0);
                    ui.label(theme::caption(&format!(
                        "{} MONAR maturing",
                        backend::format_monar(immature_balance)
                    )));
                }
                if !balance_loaded && !scan_configured {
                    ui.add_space(4.0);
                    ui.label(theme::caption("Set up a chain source to load balances."));
                } else if !balance_loaded && (app.inputs_scan_inflight || app.balance_scan_inflight)
                {
                    ui.add_space(4.0);
                    ui.label(theme::caption("Scanning balances…"));
                }
                ui.add_space(6.0);
                theme::divider(ui);
                ui.add_space(4.0);
                if !scan_configured {
                    ui.label(theme::caption(
                        "Connect a validated chain source before sending.",
                    ));
                    if ui
                        .add(theme::button_secondary("Set up chain source"))
                        .clicked()
                    {
                        app.page = Page::Node;
                    }
                } else if pq_shielded {
                    ui.label(theme::caption(if mode == backend::FundingPool::Shielded {
                        "Withdraw up to four whole notes from this account. The payout and note count are public. Private transfers need one note with change."
                    } else {
                        "Shielding uses one eligible output with change. The deposit amount is public."
                    }));
                } else if pq_testnet {
                    ui.label(theme::caption(
                        "Transparent inputs are selected automatically from the validated chain when you send.",
                    ));
                    ui.label(theme::caption(
                        "Shielded payments are not available on this PQ testnet.",
                    ));
                } else if inputs_height.is_none() {
                    ui.label(theme::caption(
                        if app.inputs_scan_inflight || app.balance_scan_inflight {
                            "Scanning spendable funds…"
                        } else {
                            "Spendable funds update automatically."
                        },
                    ));
                    ui.add_space(4.0);
                }
                if !pq_testnet {
                    ui.add(egui::Checkbox::new(
                        &mut app.send_manual_open,
                        "Choose inputs manually",
                    ));
                    ui.label(theme::caption(if app.send_manual_open {
                        "Inputs are shown below."
                    } else {
                        "Automatic selection covers the amount and fee."
                    }));
                    if !app.send_manual_open && !app.auto_inputs_selection {
                        app.auto_inputs_selection = true;
                        restore_auto_selection.set(true);
                    }
                }
            });
        };
        let manual = |app: &mut Self, ui: &mut egui::Ui| {
            if pq_testnet || !app.send_manual_open {
                return;
            }
            section_card(ui, "Funds", |ui| {
                ui.label(theme::section("MANUAL INPUT SELECTION"));
                let selected_count = match mode {
                    backend::FundingPool::Transparent => app.send_coins.len(),
                    backend::FundingPool::Shielded => app.send_notes.len(),
                };
                ui.label(theme::caption(&format!(
                    "Selected {selected_count} input{}.",
                    if selected_count == 1 { "" } else { "s" }
                )));
                ui.add_space(4.0);
                if mode == backend::FundingPool::Shielded {
                    if notes.is_empty() {
                        ui.label(theme::caption(if inputs_height.is_some() {
                            "No unspent shielded notes found."
                        } else {
                            "Notes appear here after scanning."
                        }));
                    } else {
                        spendable_rows(ui, "shielded-notes", notes.len(), |ui, range| {
                            for index in range {
                                let note = &notes[index];
                                let mut selected = app.send_notes.contains(&note.nullifier);
                                ui.horizontal_wrapped(|ui| {
                                    ui.add_enabled_ui(!busy && note.selectable(), |ui| {
                                        if ui.checkbox(&mut selected, "").changed() {
                                            if selected {
                                                app.send_notes.insert(note.nullifier.clone());
                                            } else {
                                                app.send_notes.remove(&note.nullifier);
                                            }
                                            app.auto_inputs_selection = false;
                                        }
                                    });
                                    ui.label(theme::caption(&format!("Note {}", index + 1)));
                                    ui.label(theme::caption(if note.selectable() {
                                        "spendable"
                                    } else {
                                        "reserved"
                                    }));
                                    ui.label(theme::mono(&atom_text(note.atoms)));
                                });
                            }
                        });
                    }
                } else if coins.is_empty() {
                    ui.label(theme::caption(if inputs_height.is_some() {
                        "No unspent transparent outputs found."
                    } else {
                        "Outputs appear here after scanning."
                    }));
                } else {
                    ui.label(theme::caption(&format!(
                        "{} spendable outputs.",
                        coins.len()
                    )));
                    spendable_rows(ui, "transparent-outputs", coins.len(), |ui, range| {
                        for coin in &coins[range] {
                            let key = (coin.transaction.clone(), coin.index);
                            let mut selected = app.send_coins.contains(&key);
                            ui.horizontal_wrapped(|ui| {
                                ui.add_enabled_ui(!busy && coin.selectable(), |ui| {
                                    if ui.checkbox(&mut selected, "").changed() {
                                        if selected {
                                            app.send_coins.insert(key.clone());
                                        } else {
                                            app.send_coins.remove(&key);
                                        }
                                        app.auto_inputs_selection = false;
                                    }
                                });
                                ui.label(theme::mono(&GuiApp::short(&coin.transaction)));
                                ui.label(theme::caption(&format!("#{}", coin.index)));
                                let note = if !coin.mature_next_block {
                                    "immature"
                                } else if coin.reserved {
                                    "reserved"
                                } else {
                                    "spendable"
                                };
                                ui.label(theme::caption(note));
                                ui.label(theme::mono(&atom_text(coin.atoms)));
                            });
                        }
                    });
                }
                ui.add_space(4.0);
                if !app.auto_inputs_selection
                    && ui
                        .add(theme::button_secondary("Use automatic selection"))
                        .clicked()
                {
                    app.auto_inputs_selection = true;
                    restore_auto_selection.set(true);
                }
            });
        };

        let mut payment = |app: &mut Self, ui: &mut egui::Ui| {
            let balance_atoms: u64 = if pq_testnet {
                if mode == backend::FundingPool::Shielded {
                    private_balance
                } else {
                    transparent_balance
                }
            } else {
                match mode {
                    backend::FundingPool::Transparent => app
                        .selected_coins(&coins, &app.send_coins)
                        .iter()
                        .fold(0u64, |sum, coin| sum.saturating_add(coin.atoms)),
                    backend::FundingPool::Shielded => notes
                        .iter()
                        .filter(|note| app.send_notes.contains(&note.nullifier))
                        .fold(0u64, |sum, note| sum.saturating_add(note.atoms)),
                }
            };
            section_card(ui, "Payment", |ui| {
                ui.label(theme::section("Payment details"));
                ui.add_space(4.0);
                ui.label(theme::caption("Recipient address"));
                let (transparent, private) = match app.form_network {
                    Network::Main => ("mont1", "monz1"),
                    Network::Test => ("testmont1", "testmonz1"),
                    Network::Regtest => ("rmont1", "rmonz1"),
                };
                if pq_shielded {
                    theme::field(
                        ui,
                        &mut app.send_address,
                        "PQ private or transparent address",
                    );
                } else if pq_testnet {
                    theme::field(ui, &mut app.send_address, "tpq1…");
                    ui.label(theme::caption(
                        "Enter a transparent PQ testnet address bound to this chain profile.",
                    ));
                } else {
                    match mode {
                        backend::FundingPool::Transparent => {
                            theme::field(
                                ui,
                                &mut app.send_address,
                                &format!("{transparent}… or {private}…"),
                            );
                            let recipient = app.send_address.trim();
                            if recipient.starts_with(transparent) {
                                ui.label(theme::caption("Public recipient and amount."));
                            } else if recipient.starts_with(private) {
                                ui.label(theme::caption(
                                "Private recipient: amount and address are shielded; transparent inputs stay public.",
                            ));
                            }
                        }
                        backend::FundingPool::Shielded => {
                            theme::field(
                                ui,
                                &mut app.send_address,
                                &format!("{private}… or {transparent}…"),
                            );
                            let recipient = app.send_address.trim();
                            if !recipient.is_empty() {
                                match backend::validate_payment_recipient(
                                    recipient,
                                    app.form_network,
                                ) {
                                    Ok(()) if recipient.starts_with(private) => {
                                        ui.label(theme::caption("Shielded recipient."))
                                    }
                                    Ok(()) => ui.label(theme::caption("Public withdrawal.")),
                                    Err(error) => ui.label(theme::caption(&error.to_string())),
                                };
                            }
                        }
                    }
                }
                ui.add_space(4.0);
                ui.columns(2, |columns| {
                    columns[0].label(theme::caption("Amount (MONAR)"));
                    amount_changed =
                        theme::field(&mut columns[0], &mut app.send_amount, "0.0").changed();
                    columns[1].label(theme::caption("Network fee (MONAR)"));
                    fee_changed =
                        theme::field(&mut columns[1], &mut app.send_fee, "0.001").changed();
                });
                egui::CollapsingHeader::new("Advanced transaction settings").show(ui, |ui| {
                    ui.add_space(4.0);
                    ui.columns(3, |columns| {
                        columns[0].label(theme::caption("Max fee (MONAR)"));
                        theme::field(&mut columns[0], &mut app.send_max_fee, "0.01");
                        if pq_shielded && mode == backend::FundingPool::Shielded {
                            columns[1].label(theme::caption("No height expiry"));
                            return;
                        }
                        columns[1].label(theme::caption("Expires after (blocks)"));
                        theme::field(&mut columns[1], &mut app.send_expiry, "20");
                        columns[2].label(theme::caption("Change"));
                        if pq_testnet {
                            columns[2].label(theme::caption("Transparent"));
                        } else if mode == backend::FundingPool::Shielded {
                            columns[2].label(theme::caption("Private, required"));
                        } else {
                            columns[2]
                                .checkbox(&mut app.state.send_change_private, "Private change");
                        }
                    });
                });
                theme::divider(ui);
                ui.add_space(6.0);
                theme::key_value(
                    ui,
                    if pq_testnet {
                        "Confirmed balance"
                    } else {
                        "Selected inputs"
                    },
                    &format!("{} MONAR", backend::format_monar(balance_atoms)),
                );
                let ready = match mode {
                    backend::FundingPool::Transparent => {
                        let spendable_total: u64 = if pq_testnet {
                            transparent_balance
                        } else {
                            coins
                                .iter()
                                .filter(|coin| coin.selectable())
                                .map(|coin| coin.atoms)
                                .sum()
                        };
                        theme::key_value(
                            ui,
                            if pq_testnet {
                                "Validated transparent"
                            } else {
                                "Mature transparent"
                            },
                            &format!("{} MONAR", backend::format_monar(spendable_total)),
                        );
                        let required =
                            backend::parse_monar(&app.send_amount)
                                .ok()
                                .and_then(|amount| {
                                    backend::parse_monar(&app.send_fee)
                                        .ok()
                                        .and_then(|fee| amount.checked_add(fee))
                                });
                        let enough = required.is_some_and(|required| balance_atoms >= required);
                        if !enough && !app.send_amount.trim().is_empty() {
                            if required.is_some_and(|required| required > spendable_total) {
                                let maturing = immature_balance;
                                ui.label(theme::caption(&format!(
                                    "Only {} MONAR mature; {} MONAR maturing.",
                                    backend::format_monar(spendable_total),
                                    backend::format_monar(maturing)
                                )));
                            } else if !pq_testnet
                                && app.send_coins.len() >= monario_wallet::MAX_TRANSPARENT_INPUTS
                            {
                                ui.label(theme::caption(&format!(
                                    "More than {} inputs needed. Lower the amount.",
                                    monario_wallet::MAX_TRANSPARENT_INPUTS
                                )));
                            } else {
                                ui.label(theme::caption("Selected funds are too low."));
                            }
                        }
                        enough
                    }
                    backend::FundingPool::Shielded if pq_shielded => {
                        ui.label(theme::caption("Fee is one atom. A new pool transaction can invalidate this payment before confirmation."));
                        backend::parse_monar(&app.send_amount)
                            .is_ok_and(|amount| amount > 0 && amount < balance_atoms)
                            && backend::parse_monar(&app.send_fee).ok() == Some(1)
                    }
                    backend::FundingPool::Shielded => match app.shielded_draft() {
                        Ok(plan) => {
                            theme::key_value(ui, "Private change", &atom_text(plan.change_atoms));
                            true
                        }
                        Err(error) => {
                            if !app.send_notes.is_empty() || !app.send_amount.trim().is_empty() {
                                ui.label(theme::caption(&error.to_string()));
                            }
                            false
                        }
                    },
                };
                ui.add_space(8.0);
                ui.add_space(6.0);
                let send_ready = if app.send_submitted {
                    false
                } else if has_construct {
                    !busy && node_can_send
                } else {
                    !busy && node_can_send && scan_configured && spend_height.is_some() && ready
                };
                if ui
                    .add_enabled(send_ready, theme::button_primary(app.send_label()))
                    .on_disabled_hover_text(if app.send_submitted {
                        "Start a new payment to send again."
                    } else if has_construct {
                        "The node is not ready to receive the signed transaction."
                    } else {
                        "Enter a valid amount and enough spendable funds."
                    })
                    .clicked()
                {
                    submit_send = true;
                }
                if !node_can_send {
                    ui.label(theme::caption("Start the node to send."));
                } else if app.send_submitted {
                    ui.label(theme::caption("Submitted to the local node."));
                } else if has_construct {
                    ui.label(theme::caption("Signed. Retry sends the same bytes."));
                }
            });
        };
        if !compact::is_active(ui) && ui.available_width() >= 780.0 {
            ui.columns(2, |columns| {
                funding(self, &mut columns[1]);
                payment(self, &mut columns[0]);
            });
        } else {
            funding(self, ui);
            payment(self, ui);
        }
        manual(self, ui);
        self.coins = coins;
        if restore_auto_selection.get() {
            self.select_send_inputs_for_amount();
        }
        if pq_testnet && !pq_shielded {
            self.send_mode = backend::FundingPool::Transparent;
        } else if chosen != self.send_mode {
            if pq_shielded && chosen == backend::FundingPool::Shielded {
                self.send_fee = backend::format_monar(1);
            }
            self.set_send_mode(chosen);
        }

        if compact::is_active(ui) && compact::includes(ui, "Delivery") && !has_construct {
            ui.label(theme::caption("No payment has been sent in this session."));
        }
        if compact::is_active(ui) && compact::includes(ui, "Status") && self.last_status.is_none() {
            ui.label(theme::caption(
                "Check a payment to see its delivery state here.",
            ));
        }
        if let Some((funding, transaction_id, fee_atoms, change_atoms, expiry_height)) = &construct
        {
            let sent = self.send_submitted;
            section_card(ui, "Delivery", |ui| {
                ui.label(theme::section(if sent { "PAYMENT SENT" } else { "SIGNED" }));
                ui.add_space(4.0);
                theme::key_value(ui, "Funding", funding.label());
                theme::key_value(ui, "Transaction id", &GuiApp::short(transaction_id));
                theme::key_value(ui, "Fee", &atom_text(*fee_atoms));
                theme::key_value(ui, "Change", &atom_text(*change_atoms));
                if pq_shielded && *funding == backend::FundingPool::Shielded {
                    theme::key_value(ui, "Validity", "Current pool state only");
                } else {
                    theme::key_value(ui, "Expiry height", &expiry_height.to_string());
                }
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if sent {
                        if ui
                            .add_enabled(!busy, theme::button_primary("New payment"))
                            .clicked()
                        {
                            self.new_payment();
                        }
                    } else if ui
                        .add_enabled(!busy, theme::button_primary("Retry send"))
                        .clicked()
                    {
                        self.submit_payment();
                    }
                    if ui
                        .add_enabled(!busy, theme::button_secondary("Check state"))
                        .clicked()
                    {
                        self.check_payment_status();
                    }
                    if ui
                        .add_enabled(!busy, theme::button_secondary("Export bytes"))
                        .clicked()
                    {
                        self.export_payment();
                    }
                });
                ui.add_space(4.0);
                ui.label(theme::caption(if sent {
                    "Submitted to the local node."
                } else {
                    "Not submitted. Retry sends the same bytes."
                }));
                if !self.exported_hex.is_empty() {
                    ui.add_space(8.0);
                    ui.label(theme::caption(
                        "Anyone with these bytes can broadcast this transaction.",
                    ));
                    ui.add(
                        egui::TextEdit::multiline(&mut self.exported_hex)
                            .desired_rows(3)
                            .desired_width(f32::INFINITY),
                    );
                }
            });
        }

        if let Some(status) = &self.last_status {
            section_card(ui, "Status", |ui| {
                ui.label(theme::section("TRANSACTION STATE"));
                render_json_summary(ui, status);
            });
        }

        if amount_changed || fee_changed {
            self.auto_inputs_selection = true;
            self.select_send_inputs_for_amount();
        }
        if submit_send {
            self.primary_send();
        }
    }

    pub(crate) fn receive(&mut self, ui: &mut egui::Ui) {
        page_header(
            ui,
            "Receive MONAR",
            "Create a transparent or private address and review validated incoming funds.",
        );
        let busy = self.is_busy();
        let balance_scanning = self.balance_scan_inflight;
        let address_queued = self.queued_address.is_some();
        let queued_kind = self.queued_address;
        let mut transparent = false;
        let mut private = false;
        let mut copy: Option<String> = None;
        let balance = std::mem::take(&mut self.balance);
        let addresses = std::mem::take(&mut self.addresses);

        if compact::includes(ui, "New address") {
            section_card(ui, "New address", |ui| {
                ui.label(theme::section("GENERATE RECEIVE ADDRESS"));
                ui.label(theme::caption("Use a fresh address per payment."));
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            !busy || (balance_scanning && !address_queued),
                            theme::button_primary(
                                if queued_kind == Some(AddressKind::Transparent) {
                                    "Transparent queued…"
                                } else {
                                    "Generate transparent address"
                                },
                            ),
                        )
                        .clicked()
                    {
                        transparent = true;
                    }
                    if ui
                        .add_enabled(
                            !busy || (balance_scanning && !address_queued),
                            theme::button_primary(if queued_kind == Some(AddressKind::Private) {
                                "Private queued…"
                            } else {
                                "Generate private address"
                            }),
                        )
                        .clicked()
                    {
                        private = true;
                    }
                });
                if let Some(address) = &self.last_generated_address {
                    ui.add_space(8.0);
                    theme::inset(ui).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(theme::caption(if address.kind == "private" {
                            "New private address"
                        } else {
                            "New transparent address"
                        }));
                        ui.add(egui::Label::new(theme::mono(&address.address)).wrap());
                        ui.horizontal_wrapped(|ui| {
                            if ui.add(theme::button_secondary("Copy address")).clicked() {
                                copy = Some(address.address.clone());
                            }
                            ui.label(theme::caption(&format!("Index {}", address.index)));
                        });
                    });
                }
            });
        }

        if compact::includes(ui, "Incoming") {
            section_card(ui, "Incoming", |ui| {
                ui.label(theme::section("INCOMING TRANSACTIONS"));
                ui.label(theme::caption(
                    "Unspent confirmed outputs. Private receipts hide the sender.",
                ));
                ui.add_space(6.0);
                if let Some(balance) = &balance {
                    let mut chosen = self.receive_filter;
                    ui.horizontal_wrapped(|ui| {
                        for option in ReceiveFilter::ALL {
                            let count = balance
                                .receipts
                                .iter()
                                .filter(|receipt| option.matches(receipt.kind))
                                .count();
                            if ui
                                .selectable_label(
                                    chosen == option,
                                    format!("{} ({count})", option.label()),
                                )
                                .clicked()
                            {
                                chosen = option;
                            }
                        }
                    });
                    self.receive_filter = chosen;
                    ui.add_space(4.0);
                    if balance.receipts.is_empty() {
                        ui.label(theme::caption(
                            "No unspent incoming receipts in the current scan.",
                        ));
                    } else {
                        let mut receipts: Vec<_> = balance
                            .receipts
                            .iter()
                            .filter(|receipt| chosen.matches(receipt.kind))
                            .collect();
                        receipts.sort_by(|left, right| {
                            right
                                .height
                                .cmp(&left.height)
                                .then_with(|| right.transaction.cmp(&left.transaction))
                                .then_with(|| right.atoms.cmp(&left.atoms))
                        });
                        if receipts.is_empty() {
                            ui.label(theme::caption(&format!(
                                "No {} receipts in the current view.",
                                chosen.label().to_lowercase()
                            )));
                        } else {
                            ui.label(theme::caption(&format!(
                                "{} of {} unspent receipts",
                                receipts.len(),
                                balance.receipts.len()
                            )));
                            let range = compact::list(
                                ui,
                                "received-funds",
                                receipts.len(),
                                if compact::is_active(ui) { 2 } else { 8 },
                            );
                            for receipt in &receipts[range] {
                                theme::divider(ui);
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(theme::section(match receipt.kind {
                                        "shielded" => "PRIVATE",
                                        _ => "TRANSPARENT",
                                    }));
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            ui.label(theme::mono(&format!(
                                                "{} MONAR",
                                                backend::format_monar(receipt.atoms)
                                            )));
                                        },
                                    );
                                });
                                ui.label(theme::caption(&format!(
                                    "Block {} · {} confirmation{}",
                                    receipt.height,
                                    receipt.confirmations,
                                    if receipt.confirmations == 1 { "" } else { "s" }
                                )));
                                let short_id = if receipt.transaction.len() == 64 {
                                    format!(
                                        "{}...{}",
                                        &receipt.transaction[..12],
                                        &receipt.transaction[56..]
                                    )
                                } else {
                                    receipt.transaction.clone()
                                };
                                ui.label(theme::caption(&format!("Tx {short_id}")));
                                if let Some(memo) = &receipt.memo {
                                    ui.label(theme::caption("Memo"));
                                    ui.add(egui::Label::new(theme::mono(memo.as_str())).wrap());
                                }
                            }
                        }
                    }
                } else {
                    ui.label(theme::caption("No incoming activity yet."));
                }
            });
        }

        if compact::includes(ui, "Addresses") {
            ui.label(theme::section("ISSUED RECEIVE ADDRESSES"));
            if addresses.is_empty() {
                card(ui, |ui| {
                    ui.label(theme::caption("No addresses yet."));
                });
            } else {
                theme::field(ui, &mut self.receive_search, "Search addresses");
                ui.horizontal_wrapped(|ui| {
                    if ui.add(theme::button_secondary("Export labels")).clicked() {
                        export_labels(self);
                    }
                    if ui.add(theme::button_secondary("Import labels")).clicked() {
                        import_labels(self);
                    }
                });
                ui.add_space(4.0);
                let query = self.receive_search.trim().to_lowercase();
                let filtered: Vec<_> = addresses
                    .iter()
                    .filter(|address| {
                        if query.is_empty() {
                            return true;
                        }
                        let label = self
                            .state
                            .address_labels
                            .get(&address.address)
                            .map_or("", String::as_str)
                            .to_lowercase();
                        address.address.to_lowercase().contains(&query)
                            || address.kind.contains(&query)
                            || address.index == query
                            || label.contains(&query)
                    })
                    .collect();
                if filtered.is_empty() {
                    ui.label(theme::caption("No address matches this search."));
                } else {
                    let range = compact::list(
                        ui,
                        "receive-addresses",
                        filtered.len(),
                        if compact::is_active(ui) { 1 } else { 6 },
                    );
                    for address in &filtered[range] {
                        card(ui, |ui| {
                            let label = self
                                .state
                                .address_labels
                                .get(&address.address)
                                .cloned()
                                .unwrap_or_default();
                            let title = if label.trim().is_empty() {
                                address.kind.to_uppercase()
                            } else {
                                label.clone()
                            };
                            ui.horizontal(|ui| {
                                ui.label(theme::section(title.as_str()));
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.add(theme::button_secondary("Copy address")).clicked()
                                        {
                                            copy = Some(address.address.clone());
                                        }
                                    },
                                );
                            });
                            ui.label(theme::caption(if address.kind == "private" {
                                "Private address"
                            } else {
                                "Transparent address"
                            }));
                            ui.add(egui::Label::new(theme::mono(&address.address)).wrap());
                            ui.label(theme::caption(&format!("Index {}", address.index)));
                            ui.add_space(4.0);
                            let mut edited = label;
                            if theme::field(ui, &mut edited, "Label (optional)").changed() {
                                if edited.trim().is_empty() {
                                    self.state.address_labels.remove(&address.address);
                                } else {
                                    self.state
                                        .address_labels
                                        .insert(address.address.clone(), edited);
                                }
                                self.persist();
                            }
                        });
                    }
                }
                ui.add_space(8.0);
                egui::CollapsingHeader::new("Address derivation and recovery").show(ui, |ui| {
                    ui.label(theme::caption(
                        "New addresses use fresh indices from the same wallet. They are not separate wallets.",
                    ));
                    ui.label(theme::caption(
                        "The encrypted backup and receipt restore issued addresses, indices and balances. Without that metadata, only funded addresses can be found on-chain.",
                    ));
                    ui.label(theme::caption(
                        "Labels are local. Export them before moving to another computer.",
                    ));
                });
            }
        }

        self.balance = balance;
        self.addresses = addresses;
        if let Some(text) = copy {
            ui.ctx().copy_text(text);
            self.success("Address copied to the clipboard.");
        }
        if transparent {
            self.new_address(AddressKind::Transparent);
        }
        if private {
            self.new_address(AddressKind::Private);
        }
    }

    pub(crate) fn mining(&mut self, ui: &mut egui::Ui) {
        page_header(ui, "Mining", "Mine MONAR with your CPU.");
        let interval = std::time::Duration::from_secs(2);
        if self.last_worker_probe.elapsed() >= interval {
            self.worker_limit = monario_randomx::mining_worker_limit();
            self.last_worker_probe = std::time::Instant::now();
        }
        ui.ctx().request_repaint_after(interval);
        let busy = self.is_busy();
        let running = self.node_kind == Some(NodeKind::Mine);
        let node_ready = self.state.node.is_some() && !self.node_manifest.trim().is_empty();
        let wallet_payout = self
            .addresses
            .iter()
            .find(|address| address.kind == "transparent")
            .map(|address| address.address.clone());
        let mut start = false;
        let mut stop = false;

        let width = ui.available_width();
        let is_compact = compact::is_active(ui);
        let show_setup = compact::includes(ui, "Setup");
        let show_start = compact::includes(ui, "Start");
        let show_status = compact::includes(ui, "Status");
        let mut render = |ui: &mut egui::Ui| {
            let mut setup = |ui: &mut egui::Ui| {
                card(ui, |ui| {
                    if show_setup {
                        ui.label(theme::section("Mining mode"));
                        ui.horizontal_wrapped(|ui| {
                            for option in PoolMode::ALL {
                                let label = option.label();
                                if theme::choice(
                                    ui,
                                    label,
                                    label,
                                    self.state.mining_pool_mode == option,
                                )
                                .clicked()
                                    && self.state.mining_pool_mode != option
                                {
                                    self.pool_credential.zeroize();
                                    self.state.mining_pool_mode = option;
                                }
                            }
                        });
                        if self.state.mining_pool_mode == PoolMode::Custom {
                            ui.horizontal_top(|ui| {
                                let width = ui.available_width();
                                let gap = ui.spacing().item_spacing.x;
                                let port_width = 106.0;
                                ui.allocate_ui_with_layout(
                                    Vec2::new((width - port_width - gap).max(0.0), 0.0),
                                    egui::Layout::top_down(egui::Align::Min),
                                    |ui| {
                                        ui.label(theme::caption("Pool host or IP"));
                                        theme::field(
                                            ui,
                                            &mut self.state.mining_pool_address,
                                            "pool.example.org",
                                        );
                                    },
                                );
                                ui.vertical(|ui| {
                                    ui.label(theme::caption("Port"));
                                    theme::field(ui, &mut self.state.mining_pool_port, "19444");
                                });
                            });
                            ui.label(theme::caption("Pool credential"));
                            let credential = theme::password_field(
                                ui,
                                &mut self.pool_credential,
                                "Paste the credential from your pool",
                            );
                            if let Some(mut editor) =
                                egui::TextEdit::load_state(ui.ctx(), credential.id)
                            {
                                editor.clear_undoer();
                                egui::TextEdit::store_state(ui.ctx(), credential.id, editor);
                            }
                            ui.label(theme::caption(
                                "Ask your Monario pool operator for the credential and register your payout address with them.",
                            ));
                        } else {
                            ui.label(theme::caption(
                                "Use your own validated node to search for blocks.",
                            ));
                        }
                    }
                    if !show_start {
                        return;
                    }
                    if show_setup {
                        ui.add_space(8.0);
                        theme::divider(ui);
                        ui.add_space(5.0);
                    }
                    if self.state.mining_pool_mode == PoolMode::Solo {
                        ui.label(theme::section("Payout address"));
                        let prefix = match self.form_network {
                            Network::Main => "mont1…",
                            Network::Test => "testmont1…",
                            Network::Regtest => "rmont1…",
                        };
                        theme::field(ui, &mut self.state.mining_address, prefix);
                        if let Some(address) = &wallet_payout
                            && ui
                                .add_enabled(
                                    !running,
                                    theme::button_secondary("Use wallet address"),
                                )
                                .clicked()
                        {
                            self.state.mining_address = address.clone();
                        }
                        ui.label(theme::caption("Mining rewards use a transparent address."));
                        ui.add_space(8.0);
                    }
                    ui.label(theme::section("CPU workers"));
                    let limit = self.worker_limit;
                    ui.add_enabled_ui(!running && limit > 0, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            egui::ComboBox::from_id_salt("mining-worker-count")
                                .selected_text(self.state.mining_workers.to_string())
                                .height(260.0)
                                .show_ui(ui, |ui| {
                                    for workers in 1..=limit {
                                        ui.selectable_value(
                                            &mut self.state.mining_workers,
                                            workers,
                                            workers.to_string(),
                                        );
                                    }
                                });
                            if limit > 1 && ui.add(theme::button_secondary("Use maximum")).clicked()
                            {
                                self.state.mining_workers = limit;
                            }
                        });
                    });
                    if limit == 0 {
                        ui.label(theme::caption(
                            "There is insufficient available memory to start mining.",
                        ));
                    } else {
                        ui.label(theme::caption(&format!(
                            "Up to {limit} on this device · 256 MiB shared cache + {} MiB scratchpads",
                            u32::from(self.state.mining_workers) * 2
                        )));
                    }
                    let pool_ready = self.state.mining_pool_mode == PoolMode::Solo
                        || (!self.pool_credential.is_empty()
                            && !self.state.mining_pool_address.trim().is_empty()
                            && !self.state.mining_pool_port.trim().is_empty());
                    ui.horizontal_wrapped(|ui| {
                        ui.add_enabled(
                            !running && !busy,
                            egui::Checkbox::new(&mut self.state.mining_secure_jit, "Secure JIT"),
                        )
                        .on_hover_text("Use the faster RandomX backend for mining. Changes apply the next time mining starts.");
                        ui.checkbox(
                            &mut self.state.mining_network_enabled,
                            "Connect to blockchain peers",
                        )
                        .on_hover_text(if self.state.mining_pool_mode == PoolMode::Custom {
                            "Custom pool always connects to your pool. This option also connects your node to blockchain peers."
                        } else {
                            "Leave unchecked to run the node locally without a peer listener."
                        });
                    });
                    if !is_compact {
                        ui.add_space(8.0);
                        theme::divider(ui);
                        ui.add_space(4.0);
                    }
                    if running {
                        stop = ui
                            .add_enabled(!busy, theme::button_danger(ui, "Stop mining"))
                            .clicked();
                    } else {
                        start = ui
                            .add_enabled(
                                !busy
                                    && self.node.is_none()
                                    && node_ready
                                    && pool_ready
                                    && (1..=limit).contains(&self.state.mining_workers)
                                    && (self.state.mining_pool_mode == PoolMode::Custom
                                        || !self.state.mining_address.trim().is_empty()),
                                theme::button_primary("Start mining"),
                            )
                            .clicked();
                    }
                    if !node_ready {
                        ui.label(theme::caption(
                            "Set up the node identity and chain manifest in Node.",
                        ));
                    } else if self.state.mining_pool_mode == PoolMode::Solo
                        && self.state.mining_address.trim().is_empty()
                    {
                        ui.label(theme::caption("Enter a payout address to start mining."));
                    } else if !pool_ready {
                        ui.label(theme::caption("Enter the pool host, port, and credential."));
                    } else if limit > 0
                        && !(1..=limit).contains(&self.state.mining_workers)
                        && !running
                    {
                        ui.label(theme::caption(
                            "Select a worker count within the current limit.",
                        ));
                    } else if self.node.is_some() && !running {
                        ui.label(theme::caption(
                            "Mining shares the same chain database as the normal node. Stop the node first.",
                        ));
                        if ui
                            .add_enabled(!busy, theme::button_danger(ui, "Stop node"))
                            .clicked()
                        {
                            stop = true;
                        }
                    }
                })
            };

            if !is_compact && width >= 780.0 {
                let gap = ui.spacing().item_spacing.x;
                ui.allocate_ui_with_layout(
                    egui::vec2(width * 0.63 - gap, 0.0),
                    egui::Layout::top_down(egui::Align::Min),
                    setup,
                );
                ui.vertical(|ui| self.mining_status(ui, running));
            } else {
                if show_setup || show_start {
                    setup(ui);
                }
                if show_status {
                    self.mining_status(ui, running);
                }
            }
        };
        if !is_compact && width >= 780.0 {
            ui.horizontal_top(render);
        } else {
            render(ui);
        }

        if start {
            self.start_node(NodeKind::Mine);
        }
        if stop {
            self.stop_node();
        }
    }

    fn mining_status(&self, ui: &mut egui::Ui, running: bool) {
        card(ui, |ui| {
            ui.label(theme::section("Mining status"));
            ui.horizontal(|ui| {
                let palette = theme::palette(ui.ctx().theme());
                let (dot, _) = ui.allocate_exact_size(egui::Vec2::splat(8.0), egui::Sense::hover());
                ui.painter().circle_filled(
                    dot.center(),
                    4.0,
                    if running {
                        palette.success
                    } else {
                        palette.muted
                    },
                );
                ui.label(theme::subtitle(if running {
                    "Miner running"
                } else {
                    "Miner stopped"
                }));
            });
            ui.label(theme::caption(self.form_network.label()));
            let live = self.live_chain_now();
            let (height, peers) = GuiApp::chain_readout(running, live.as_ref());
            theme::key_value(ui, "Local height", &height);
            theme::key_value(ui, "Connected peers", &peers);
            if let Some(balance) = &self.balance {
                ui.add_space(6.0);
                theme::divider(ui);
                theme::key_value(
                    ui,
                    "Transparent balance",
                    &format!("{} MONAR", backend::format_monar(balance.transparent)),
                );
                theme::key_value(
                    ui,
                    "Maturing mining rewards",
                    &format!("{} MONAR", backend::format_monar(balance.immature)),
                );
            }
            if let Some(status) = &self.node_status {
                ui.add_space(6.0);
                theme::divider(ui);
                match &status.mining {
                    Some(mining) => {
                        theme::key_value(
                            ui,
                            "Workers",
                            &format!("{} / {}", mining.workers, self.state.mining_workers),
                        );
                        theme::key_value(
                            ui,
                            "Job refreshed",
                            if mining.refreshed { "yes" } else { "waiting" },
                        );
                        theme::key_value(
                            ui,
                            "Job id",
                            &mining
                                .job
                                .as_deref()
                                .map(GuiApp::short)
                                .unwrap_or_else(|| "—".into()),
                        );
                        theme::key_value(
                            ui,
                            "Accepted",
                            &mining
                                .accepted
                                .as_deref()
                                .map(GuiApp::short)
                                .unwrap_or_else(|| "—".into()),
                        );
                    }
                    None => {
                        ui.label(theme::caption("The node is running without mining."));
                    }
                }
                if let Some(pool) = &status.pool {
                    ui.add_space(6.0);
                    if pool.phase == Some(backend::PoolPhase::Rejected) {
                        ui.colored_label(
                            theme::palette(ui.ctx().theme()).danger,
                            backend::POOL_AUTH_REJECTED,
                        );
                    } else {
                        let connection = match pool.phase {
                            Some(backend::PoolPhase::Authenticated) => "authenticated",
                            Some(backend::PoolPhase::Authenticating) => "authenticating",
                            Some(backend::PoolPhase::Handshake) => "handshaking",
                            Some(backend::PoolPhase::Offline) => "offline",
                            Some(backend::PoolPhase::Rejected) => "rejected",
                            Some(backend::PoolPhase::Unknown) | None => {
                                if pool.connected {
                                    "yes"
                                } else {
                                    "no"
                                }
                            }
                        };
                        theme::key_value(ui, "Pool connection", connection);
                        theme::key_value(
                            ui,
                            "Pool assigned",
                            if pool.assigned { "yes" } else { "no" },
                        );
                    }
                    theme::key_value(ui, "Shares submitted", &pool.submitted.to_string());
                    theme::key_value(ui, "Block candidates", &pool.block_candidates.to_string());
                }
                if status.finality_warning {
                    ui.add_space(6.0);
                    ui.colored_label(
                            theme::palette(ui.ctx().theme()).danger,
                            "Finality warning: a warn-mode pinned block was left behind by a heavier branch. The node is following chainwork; this is local policy, not guaranteed finality.",
                        );
                }
                if status.pool.is_some() {
                    ui.label(theme::caption("Shares do not represent wallet payouts. Pools must use the Monario pool protocol."));
                }
            } else if running {
                ui.label(theme::caption("Waiting for the first status update."));
            }
        });
    }

    pub(crate) fn node(&mut self, ui: &mut egui::Ui) {
        page_header(
            ui,
            "Node settings",
            "Your wallet’s local node keeps balances and transactions up to date.",
        );
        let busy = self.is_busy();
        let running = self.node.is_some();
        let live = self.live_chain_now();
        let mut create_identity = false;
        let mut verify_identity = false;
        let mut create_inbox = false;
        let mut start_run = false;
        let mut pull_remote = false;
        let mut stop = false;
        let mut copy: Option<String> = None;
        let mut auto_start_changed = false;

        section_card(ui, "Overview", |ui| {
            ui.label(theme::section("LOCAL NODE"));
            ui.label(theme::subtitle(if running {
                "Connected node is running"
            } else if self.state.node.is_some() {
                "Node is ready to start"
            } else {
                "Node setup required"
            }));
            if running {
                let (height, peers) = GuiApp::chain_readout(true, live.as_ref());
                ui.horizontal_wrapped(|ui| {
                    theme::key_value(ui, "Height", &height);
                    theme::key_value(ui, "Peers", &peers);
                });
            } else {
                ui.label(theme::caption(if self.state.node.is_some() {
                    "The bundled signed peer list is used automatically on Testnet. Other networks need pinned peers."
                } else {
                    "Set up a node once to validate blocks and keep your wallet in sync."
                }));
            }
            auto_start_changed = ui
                .checkbox(
                    &mut self.state.node_auto_start,
                    "Start node when wallet unlocks",
                )
                .changed();
            ui.horizontal_wrapped(|ui| {
                if running {
                    if ui
                        .add_enabled(!busy, theme::button_danger(ui, "Stop node"))
                        .clicked()
                    {
                        stop = true;
                    }
                } else if self.state.node.is_some()
                    && ui
                        .add_enabled(
                            !busy && !self.node_manifest.trim().is_empty(),
                            theme::button_primary("Start node"),
                        )
                        .clicked()
                {
                    start_run = true;
                }
                if self.state.node.is_none() {
                    ui.label(theme::caption(
                        "Create or open a node identity in Advanced node configuration.",
                    ));
                }
            });
            ui.label(theme::caption(
                "Runs only while this wallet is open and never mines. Inbound listening stays off unless you enable it in Advanced.",
            ));
        });

        let advanced = |ui: &mut egui::Ui| {
            section_card(ui, "Identity", |ui| {
                ui.label(theme::section("NODE IDENTITY"));
                ui.label(theme::caption(
                    "Set up a local node identity to sync and submit transactions.",
                ));
                ui.add_space(4.0);
                ui.label(theme::caption("Directory"));
                theme::field(ui, &mut self.node_dir, "C:\\Monario\\node");
                ui.add_space(4.0);
                ui.label(theme::caption("Validation profile"));
                theme::field(ui, &mut self.node_profile, "64 lowercase hex");
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let half = (ui.available_width() - ui.spacing().item_spacing.x - 10.0) * 0.5;
                    ui.allocate_ui_with_layout(
                        Vec2::new(half, ui.available_height()),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.label(theme::caption("Peers file"));
                            theme::field(ui, &mut self.node_peers, "peers.json");
                        },
                    );
                    ui.add_space(10.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(half, ui.available_height()),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.label(theme::caption("Chain manifest"));
                            theme::field(ui, &mut self.node_manifest, "chain.json");
                        },
                    );
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let half = (ui.available_width() - ui.spacing().item_spacing.x - 10.0) * 0.5;
                    ui.allocate_ui_with_layout(
                        Vec2::new(half, ui.available_height()),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.label(theme::caption("Public key (existing)"));
                            theme::field(ui, &mut self.node_public_key, "64 lowercase hex");
                        },
                    );
                    ui.add_space(10.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(half, ui.available_height()),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.label(theme::caption("Revision"));
                            theme::field(ui, &mut self.node_revision, "0");
                        },
                    );
                });
                ui.add_space(4.0);
                ui.label(theme::caption("Submission inbox name"));
                theme::field(ui, &mut self.state.inbox, "wallet");
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!busy, theme::button_primary("Create identity"))
                        .clicked()
                    {
                        create_identity = true;
                    }
                    if ui
                        .add_enabled(!busy, theme::button_secondary("Verify existing"))
                        .clicked()
                    {
                        verify_identity = true;
                    }
                });
                ui.add_space(4.0);
                if ui
                    .add_enabled(!busy, theme::button_secondary("Create inbox"))
                    .clicked()
                {
                    create_inbox = true;
                }
            });
            section_card(ui, "Peers", |ui| {
                ui.label(theme::section("PINNED PEERS MANIFEST"));
                ui.label(theme::caption(
                    "Explicit pinned peers only. DNS names are rejected, the listener may be 'off', and automatic peer discovery is not implemented.",
                ));
                ui.add_space(4.0);
                theme::multiline_field(
                    ui,
                    &mut self.peers_text,
                    "{\"version\":1,\"profile\":\"…\",\"listen\":\"off\",\"peers\":[]}",
                    7,
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!busy, theme::button_secondary("Load offline template"))
                        .clicked()
                    {
                        self.load_peers_template();
                    }
                    if ui
                        .add_enabled(!busy, theme::button_secondary("Validate and write"))
                        .clicked()
                    {
                        self.write_peers();
                    }
                });
                ui.label(theme::caption(
                    "The writer refuses to replace an existing peers file. Remove it explicitly to rotate pinned peers.",
                ));
            });
            section_card(ui, "Chain", |ui| {
                ui.label(theme::section("CHAIN SOURCE"));
                ui.label(theme::caption(
                    "Point at an existing, independently validated chain database and its manifest.",
                ));
                ui.add_space(4.0);
                ui.label(theme::caption("Chain directory"));
                theme::field(ui, &mut self.state.source.directory, "C:\\Monario\\chain");
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let half = (ui.available_width() - ui.spacing().item_spacing.x - 10.0) * 0.5;
                    ui.allocate_ui_with_layout(
                        Vec2::new(half, ui.available_height()),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.label(theme::caption("Manifest file"));
                            theme::field(ui, &mut self.state.source.manifest, "chain.json");
                        },
                    );
                    ui.add_space(10.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(half, ui.available_height()),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.label(theme::caption("Validation profile"));
                            theme::field(ui, &mut self.state.source.profile, "64 lowercase hex");
                        },
                    );
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let third =
                        (ui.available_width() - 2.0 * (ui.spacing().item_spacing.x + 10.0)) / 3.0;
                    ui.allocate_ui_with_layout(
                        Vec2::new(third, ui.available_height()),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.label(theme::caption("External window"));
                            let mut text = self.state.source.external.to_string();
                            if theme::field(ui, &mut text, "20").changed() {
                                self.state.source.external = text.parse().unwrap_or(0);
                            }
                        },
                    );
                    ui.add_space(10.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(third, ui.available_height()),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.label(theme::caption("Internal window"));
                            let mut text = self.state.source.internal.to_string();
                            if theme::field(ui, &mut text, "20").changed() {
                                self.state.source.internal = text.parse().unwrap_or(0);
                            }
                        },
                    );
                    ui.add_space(10.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(third, ui.available_height()),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.label(theme::caption("Account"));
                            let mut text = self.state.source.account.to_string();
                            if theme::field(ui, &mut text, "0").changed() {
                                self.state.source.account = text.parse().unwrap_or(0);
                            }
                        },
                    );
                });
                ui.add_space(4.0);
                ui.label(theme::caption("Trusted chain checkpoint (optional)"));
                theme::field(ui, &mut self.state.source.checkpoint, "64 lowercase hex");
                ui.checkbox(&mut self.state.source.rescan, "Force a full scan rebuild");
                ui.add_space(6.0);
                if ui.add(theme::button_secondary("Save settings")).clicked() {
                    match self.state.save() {
                        Ok(()) => self.success("Settings saved."),
                        Err(error) => self.error(error),
                    }
                }
                ui.label(theme::caption(
                        "A checkpoint pin must come from independently validated state. A missing or corrupt pin never silently falls back.",
                    ));
            });

            section_card(ui, "Remote scan", |ui| {
                ui.label(theme::section("REMOTE PAGE BOOTSTRAP"));
                ui.label(theme::caption(
                    "Pull pages from a node started with --enable-scan. Every block is fully validated and committed locally; no wallet or password is opened. Non-loopback endpoints require the node's published scan public key and use the encrypted, key-pinned scan transport.",
                ));
                ui.add_space(4.0);
                ui.label(theme::caption("Remote scan endpoint (numeric HOST:PORT)"));
                theme::field(ui, &mut self.state.remote_address, "127.0.0.1:PORT");
                ui.add_space(4.0);
                ui.label(theme::caption(
                    "Scan public key from the node receipt (required unless loopback)",
                ));
                theme::field(ui, &mut self.state.remote_public_key, "64 lowercase hex");
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let half = (ui.available_width() - ui.spacing().item_spacing.x - 10.0) * 0.5;
                    ui.allocate_ui_with_layout(
                        Vec2::new(half, ui.available_height()),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.label(theme::caption("Token file under the chain directory"));
                            theme::field(ui, &mut self.state.remote_token_file, "scan.token");
                        },
                    );
                    ui.add_space(10.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(half, ui.available_height()),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.label(theme::caption("Blocks per pull"));
                            let mut text = self.state.remote_max_blocks.to_string();
                            if theme::field(ui, &mut text, "1000").changed() {
                                self.state.remote_max_blocks = text.parse().unwrap_or(0);
                            }
                        },
                    );
                });
                ui.add_space(6.0);
                if ui
                    .add_enabled(!busy, theme::button_secondary("Pull remote pages"))
                    .clicked()
                {
                    pull_remote = true;
                }
                if let Some(value) = &self.remote_result {
                    let blocks = value.get("blocks").and_then(|v| v.as_u64()).unwrap_or(0);
                    let height = value.get("height").and_then(|v| v.as_str()).unwrap_or("?");
                    let tip = value.get("tip").and_then(|v| v.as_str()).unwrap_or("?");
                    ui.label(theme::caption(&format!(
                        "Committed {blocks} blocks. Local height {height}. Tip {tip}."
                    )));
                }
                ui.label(theme::caption(
                    "Repeat to continue past the block limit, then run Balance to scan the updated chain. The source can withhold data but cannot forge a block.",
                ));
            });

            section_card(ui, "Runtime", |ui| {
                ui.label(theme::section("RUNTIME DETAILS"));
                ui.add_space(6.0);
                ui.label(theme::caption("Optional trusted checkpoint for startup"));
                theme::field(ui, &mut self.node_checkpoint, "64 lowercase hex");
                ui.add_space(6.0);
                if let Some(kind) = self.node_kind {
                    ui.label(theme::caption(match kind {
                        NodeKind::Run => "Node runtime is active.",
                        NodeKind::Mine => "Local miner runtime is active.",
                    }));
                } else if running {
                    ui.label(theme::caption("A process is active."));
                } else {
                    ui.label(theme::caption("No node process is active."));
                }
                ui.label(theme::caption(
                    "Ctrl-C also requests shutdown in a terminal. This GUI writes a bounded stop file and waits, then kills only if the process does not exit.",
                ));
            });

            if compact::is_active(ui) && compact::includes(ui, "Live") && self.node_status.is_none()
            {
                ui.label(theme::caption("No node status is available."));
            }
            if let Some(status) = &self.node_status {
                section_card(ui, "Live", |ui| {
                    ui.label(theme::section("LIVE SNAPSHOT"));
                    let (height, peers) = GuiApp::chain_readout(true, live.as_ref());
                    theme::key_value(ui, "Local height", &height);
                    theme::key_value(ui, "Tip", &GuiApp::short(&status.tip));
                    theme::key_value(ui, "Connected peers", &peers);
                    theme::key_value(
                        ui,
                        "Peer-reported height (unverified)",
                        status.peer_height.as_deref().unwrap_or("waiting"),
                    );
                    theme::key_value(
                        ui,
                        "Stopped flag",
                        if status.stopped { "true" } else { "false" },
                    );
                    if let Some(mining) = &status.mining {
                        theme::key_value(ui, "Mining workers", &mining.workers.to_string());
                    }
                    if !status.candidates.is_empty() {
                        ui.add_space(6.0);
                        ui.label(theme::section("UNTRUSTED DISCOVERY CANDIDATES"));
                        let range = if compact::is_active(ui) {
                            compact::list(ui, "peer-candidates", status.candidates.len(), 3)
                        } else {
                            0..status.candidates.len()
                        };
                        for candidate in &status.candidates[range] {
                            ui.horizontal(|ui| {
                                ui.label(theme::mono(&candidate.address));
                                ui.label(theme::mono(&GuiApp::short(&candidate.public_key)));
                                if ui.add(theme::button_secondary("Copy JSON")).clicked() {
                                    copy = Some(format!(
                                        "{{\"address\":\"{}\",\"public_key\":\"{}\"}}",
                                        candidate.address, candidate.public_key
                                    ));
                                }
                            });
                        }
                        ui.label(theme::caption(
                            "Peer-supplied and never dialed automatically. Paste into the pinned peers manifest and validate explicitly.",
                        ));
                    }
                });
            }

            if let Some(text) = copy {
                ui.ctx().copy_text(text);
                self.success("Candidate JSON copied. Paste and validate it explicitly.");
            }

            if compact::is_active(ui) && compact::includes(ui, "Logs") && self.node.is_none() {
                ui.label(theme::caption("No node process is running."));
            }
            if let Some(node) = &self.node {
                let stderr = node.stderr_tail();
                if !stderr.trim().is_empty() {
                    section_card(ui, "Logs", |ui| {
                        ui.label(theme::section("RECENT STDERR"));
                        let mut text = stderr;
                        ui.add(
                            egui::TextEdit::multiline(&mut text)
                                .desired_rows(4)
                                .desired_width(f32::INFINITY),
                        );
                    });
                }
            }
        };
        if compact::is_active(ui) {
            advanced(ui);
        } else {
            ui.collapsing("Advanced node and scan configuration", advanced);
        }

        if create_identity {
            self.create_node_identity();
        }
        if verify_identity {
            self.open_node_identity();
        }
        if create_inbox {
            self.create_inbox();
        }
        if start_run {
            self.start_node(NodeKind::Run);
        }
        if pull_remote {
            self.pull_remote();
        }
        if stop {
            self.stop_node();
        }
        if auto_start_changed {
            if let Err(error) = self.state.save() {
                self.state.node_auto_start = !self.state.node_auto_start;
                self.error(error);
            } else if self.state.node_auto_start && self.unlocked {
                self.auto_start_node_after_unlock();
            }
        }
    }

    pub(crate) fn settings(&mut self, ui: &mut egui::Ui) {
        page_header(
            ui,
            "Wallet settings",
            "Manage your saved wallet, password and encrypted backups.",
        );
        let busy = self.is_busy();

        section_card(ui, "Appearance", |ui| {
            ui.label(theme::section("APPEARANCE"));
            ui.label(theme::caption(
                "Choose how Monario looks. System follows your device setting.",
            ));
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                for option in Appearance::ALL {
                    if theme::choice(
                        ui,
                        option.label(),
                        option.label(),
                        self.state.appearance == option,
                    )
                    .clicked()
                        && self.state.appearance != option
                    {
                        self.state.appearance = option;
                        theme::set_appearance(ui.ctx(), option);
                        self.persist();
                    }
                }
            });
        });

        section_card(ui, "Wallet", |ui| {
            ui.label(theme::section("ACTIVE WALLET"));
            if let Some(wallet) = &self.state.wallet {
                theme::key_value(ui, "Name", &wallet.name);
                theme::key_value(ui, "Network", wallet.network.label());
                theme::key_value(ui, "Directory", &wallet.directory);
                theme::key_value(ui, "Wallet id", &wallet.wallet_id);
                theme::key_value(ui, "Revision", &wallet.revision.to_string());
            } else {
                ui.label(theme::caption("No wallet selected."));
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.add(theme::button_secondary("Lock now")).clicked() {
                    self.lock();
                }
                if ui
                    .add(theme::button_secondary("Forget profile"))
                    .on_hover_text("Removes the saved selector only. Files are never deleted.")
                    .clicked()
                {
                    self.state.wallet = None;
                    self.persist();
                    self.unlocked = false;
                    self.info("Profile forgotten. Wallet files remain on disk.");
                }
            });
        });

        section_card(ui, "Password", |ui| {
            ui.label(theme::section("CHANGE PASSWORD"));
            ui.label(theme::caption(
                "Re-encrypts the wallet. The wallet locks after a successful change.",
            ));
            ui.add_space(4.0);
            ui.label(theme::caption("New password"));
            if self.reveal {
                theme::field(ui, &mut self.new_password, "12 to 1024 bytes");
            } else {
                theme::password_field(ui, &mut self.new_password, "12 to 1024 bytes");
            }
            ui.add_space(4.0);
            ui.label(theme::caption("Confirm new password"));
            if self.reveal {
                theme::field(ui, &mut self.confirm, "Repeat the new password");
            } else {
                theme::password_field(ui, &mut self.confirm, "Repeat the new password");
            }
            ui.add_space(8.0);
            if ui
                .add_enabled(!busy, theme::button_primary("Change password"))
                .clicked()
            {
                self.change_password();
            }
        });
        section_card(ui, "Backup", |ui| {
            ui.label(theme::section("ENCRYPTED BACKUP"));
            ui.label(theme::caption(
                "Creates a separate encrypted wallet copy with its own password and receipt.",
            ));
            ui.add_space(4.0);
            ui.label(theme::caption("Backup name"));
            theme::field(ui, &mut self.backup_name, "backup");
            ui.add_space(4.0);
            folder_field(
                ui,
                "Backup destination (optional)",
                &mut self.backup_destination,
                false,
            );
            ui.add_space(4.0);
            ui.label(theme::caption("Backup password"));
            if self.reveal {
                theme::field(ui, &mut self.backup_password, "12 to 1024 bytes");
            } else {
                theme::password_field(ui, &mut self.backup_password, "12 to 1024 bytes");
            }
            ui.add_space(4.0);
            ui.label(theme::caption("Confirm backup password"));
            if self.reveal {
                theme::field(ui, &mut self.confirm, "Repeat the backup password");
            } else {
                theme::password_field(ui, &mut self.confirm, "Repeat the backup password");
            }
            ui.add_space(8.0);
            if ui
                .add_enabled(!busy, theme::button_secondary("Write backup"))
                .clicked()
            {
                self.backup_wallet();
            }
        });
        section_card(ui, "Receipts", |ui| {
            if compact::is_active(ui) {
                ui.label(theme::section("WALLET RECEIPTS"));
            }
            if let Some(receipt) = self.backup_receipt.clone() {
                ui.add_space(8.0);
                ui.label(theme::caption(
                    "Recovery receipt. Keep it with the backup; recovery needs its wallet id and revision.",
                ));
                ui.add(egui::Label::new(theme::mono(&receipt)).wrap());
                if ui
                    .add(theme::button_secondary("Copy recovery receipt"))
                    .clicked()
                {
                    ui.ctx().copy_text(receipt.clone());
                }
                self.report_receipt_save(save_receipt(
                    ui,
                    &receipt,
                    "monario-recovery-receipt.txt",
                ));
            }
            if let Some(wallet) = &self.state.wallet {
                let receipt = format!(
                    "Monario wallet receipt\nNetwork: {}\nWallet id: {}\nRevision: {}",
                    wallet.network.as_str(),
                    wallet.wallet_id,
                    wallet.revision,
                );
                ui.add_space(8.0);
                ui.label(theme::caption(
                    "Save the current wallet receipt to open this wallet on another computer.",
                ));
                self.report_receipt_save(save_receipt(ui, &receipt, "monario-wallet-receipt.txt"));
            }
        });

        section_card(ui, "Discovery", |ui| {
            ui.label(theme::section("ACCOUNT DISCOVERY"));
            ui.label(theme::caption(
                "Bounded transparent gap-limit discovery over the configured validated chain. Observed indices are a lower bound; unused issued addresses leave no chain trace.",
            ));
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let quarter =
                    (ui.available_width() - 3.0 * (ui.spacing().item_spacing.x + 10.0)) / 4.0;
                ui.allocate_ui_with_layout(
                    Vec2::new(quarter, ui.available_height()),
                    egui::Layout::top_down(egui::Align::LEFT),
                    |ui| {
                        ui.label(theme::caption("Account"));
                        theme::field(ui, &mut self.discovery_account, "0");
                    },
                );
                ui.add_space(10.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(quarter, ui.available_height()),
                    egui::Layout::top_down(egui::Align::LEFT),
                    |ui| {
                        ui.label(theme::caption("Gap"));
                        theme::field(ui, &mut self.discovery_gap, "20");
                    },
                );
                ui.add_space(10.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(quarter, ui.available_height()),
                    egui::Layout::top_down(egui::Align::LEFT),
                    |ui| {
                        ui.label(theme::caption("Start"));
                        theme::field(ui, &mut self.discovery_start, "64");
                    },
                );
                ui.add_space(10.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(quarter, ui.available_height()),
                    egui::Layout::top_down(egui::Align::LEFT),
                    |ui| {
                        ui.label(theme::caption("Max"));
                        theme::field(ui, &mut self.discovery_max, "10000");
                    },
                );
            });
            ui.add_space(6.0);
            if ui
                .add_enabled(!busy, theme::button_secondary("Run discovery"))
                .clicked()
            {
                self.run_discovery();
            }
            if let Some(result) = &self.discovery_result {
                let text = |key: &str| {
                    result
                        .get(key)
                        .map(|value| {
                            value
                                .as_u64()
                                .map(|n| n.to_string())
                                .or_else(|| value.as_str().map(str::to_owned))
                                .unwrap_or_else(|| value.to_string())
                        })
                        .unwrap_or_else(|| "—".into())
                };
                ui.add_space(6.0);
                theme::key_value(ui, "Window", &text("window"));
                theme::key_value(ui, "Saturated", &text("saturated"));
                theme::key_value(
                    ui,
                    "Observed external",
                    result
                        .get("observed")
                        .and_then(|v| v.get("transparent_external"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("—"),
                );
                theme::key_value(
                    ui,
                    "Observed internal",
                    result
                        .get("observed")
                        .and_then(|v| v.get("transparent_internal"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("—"),
                );
                theme::key_value(
                    ui,
                    "Transparent atoms",
                    &text("confirmed_transparent_atoms"),
                );
                theme::key_value(ui, "Private atoms", &text("confirmed_private_atoms"));
                ui.label(theme::caption(
                    "Saturated means the configured maximum window was reached; raise it explicitly if you have evidence of higher indices.",
                ));
            }
        });

        section_card(ui, "Helpers", |ui| {
            ui.label(theme::section("HELPER PROGRAMS"));
            let exe = std::env::current_exe()
                .ok()
                .and_then(|path| path.parent().map(|parent| parent.to_path_buf()));
            ui.label(theme::caption(
                "The GUI looks for the helpers next to itself, then on PATH. No shell is used.",
            ));
            ui.add_space(4.0);
            theme::key_value(
                ui,
                "Wallet helper",
                &backend::resolve_program(backend::Program::Wallet, exe.as_deref())
                    .map(|path| path.display().to_string())
                    .unwrap_or_else(|error| error.to_string()),
            );
            theme::key_value(
                ui,
                "Node helper",
                &backend::resolve_program(backend::Program::Node, exe.as_deref())
                    .map(|path| path.display().to_string())
                    .unwrap_or_else(|error| error.to_string()),
            );
            ui.label(theme::caption(
                "Override with MONARIO_WALLET_BIN or MONARIO_NODE_BIN if needed.",
            ));
        });

        section_card(ui, "Limits", |ui| {
            ui.horizontal(|ui| {
                ui.label(theme::section("WALLET LIMITS"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .selectable_label(
                            self.show_limitations,
                            if self.show_limitations {
                                "Hide"
                            } else {
                                "Show"
                            },
                        )
                        .clicked()
                    {
                        self.show_limitations = !self.show_limitations;
                    }
                });
            });
            if self.show_limitations {
                for line in [
                    "Send selects mature, unreserved funds automatically; manual input selection is optional.",
                    "Balances reflect the last validated scan and update automatically while the node runs.",
                    "Pool shares are tracked by the pool. Confirm payouts with the pool operator.",
                ] {
                    ui.label(theme::caption(&format!("• {line}")));
                }
            }
        });

        section_card(ui, "Updates", |ui| {
            ui.label(theme::section("MONARIO UPDATES"));
            ui.horizontal(|ui| {
                theme::key_value(ui, "Installed version", crate::app::APP_VERSION);
                if ui
                    .add_enabled(
                        self.state.network() == backend::Network::Test
                            && !matches!(
                                self.update_view,
                                crate::app::UpdateView::Checking
                                    | crate::app::UpdateView::Downloading
                                    | crate::app::UpdateView::Installing
                            ),
                        theme::button_secondary("Check for updates"),
                    )
                    .clicked()
                {
                    self.check_updates();
                }
            });
            match self.update_view.clone() {
                crate::app::UpdateView::Idle => {
                    ui.label(theme::caption(
                        "Updates are checked only when you ask. Monario verifies the release signature before offering a download.",
                    ));
                }
                crate::app::UpdateView::Checking => {
                    ui.label(theme::caption("Checking the signed release information…"));
                }
                crate::app::UpdateView::Current => {
                    ui.label(theme::caption("This wallet is up to date."));
                }
                crate::app::UpdateView::Available(update) => {
                    if self.state.network() == backend::Network::Test {
                        ui.label(theme::caption(&format!(
                            "Version {} is available for this device.",
                            update.version
                        )));
                        if ui
                            .add_enabled(self.node.is_none(), theme::button_primary("Update now"))
                            .clicked()
                        {
                            self.download_update(update);
                        }
                        if self.node.is_some() {
                            ui.label(theme::caption(
                                "Stop the local node before installing an update.",
                            ));
                        }
                    }
                }
                crate::app::UpdateView::Downloading => {
                    ui.label(theme::caption(
                        "Downloading and verifying the signed update…",
                    ));
                }
                crate::app::UpdateView::Installing => {
                    ui.label(theme::caption(
                        "Update verified. Restarting Monario; your wallet files stay in place…",
                    ));
                }
                crate::app::UpdateView::Failed(message) => {
                    ui.label(theme::caption(message));
                }
            }
            if self.state.network() != backend::Network::Test {
                ui.label(theme::caption(
                    "Signed desktop updates are available for Testnet only at this stage.",
                ));
            }
        });
    }
}

fn render_json_summary(ui: &mut egui::Ui, value: &serde_json::Value) {
    let fields = [
        ("state", "State"),
        ("reservation", "Reservation"),
        ("transaction_id", "Transaction id"),
        ("height", "Height"),
        ("validated_tip", "Validated tip"),
        ("confirmations", "Confirmations"),
        ("signed_bytes_available", "Signed bytes available"),
        ("chain_confirmation_proven", "Chain confirmation proven"),
        ("network_delivery_proven", "Network delivery proven"),
        ("phase", "Inbox phase"),
    ];
    let mut shown = false;
    for (key, label) in fields {
        if let Some(field) = value.get(key) {
            shown = true;
            let text = field
                .as_str()
                .map(str::to_owned)
                .or_else(|| field.as_bool().map(|b| b.to_string()))
                .or_else(|| field.as_u64().map(|n| n.to_string()))
                .unwrap_or_else(|| field.to_string());
            theme::key_value(ui, label, &GuiApp::short(&text));
        }
    }
    if !shown {
        let mut text = serde_json::to_string_pretty(value).unwrap_or_default();
        if text.len() > 8_000 {
            text.truncate(8_000);
        }
        ui.add(
            egui::TextEdit::multiline(&mut text)
                .desired_rows(5)
                .desired_width(f32::INFINITY),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_labels_roundtrip_through_export_json() {
        let mut labels = std::collections::BTreeMap::new();
        labels.insert("testmont1example".to_owned(), "Savings".to_owned());
        labels.insert("testmonz1example".to_owned(), "Cold storage".to_owned());
        let bytes = encode_labels(&labels).unwrap();
        assert_eq!(decode_labels(&bytes).unwrap(), labels);
    }

    #[test]
    fn label_import_is_bounded_and_rejects_wrong_shapes() {
        assert!(decode_labels(br#"{"version":1,"labels":[]}"#).is_err());
        let too_long = "x".repeat(65);
        let document = serde_json::json!({
            "version": 1,
            "labels": { "testmont1example": too_long },
        });
        assert!(decode_labels(&serde_json::to_vec(&document).unwrap()).is_err());
    }
}
