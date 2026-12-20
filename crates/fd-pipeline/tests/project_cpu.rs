//! The CPU model a project stores (`project.toml`, key `cpu`) against the model a session reads
//! the image with: the session refuses a project of another model before it analyses anything,
//! `read_project` refuses it for a session that is open, and the stored value reads back. On the
//! fixture `cpumodel` (m68k, whose functions differ between the models) and on a PE image (which
//! has no model).

use std::path::{Path, PathBuf};

use fd_pipeline::fd_project::{self, Meta, Project};
use fd_pipeline::{CpuModel, Error, Options};

fn fixture(name: &str) -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "../fd-image/tests/fixtures", name].iter().collect()
}

/// A scratch directory with a copy of `source` as `prog` and, next to it, a project of it that
/// stores `cpu` (the text `project.toml` has for the key).
fn project_of(test: &str, source: &str, cpu: Option<String>) -> (PathBuf, PathBuf) {
    let dir = fd_testkit::cc::scratch_dir().join("fd-pipeline-project-cpu").join(test);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let bin = dir.join("prog");
    std::fs::copy(fixture(source), &bin).expect("copy the fixture");
    let data = std::fs::read(&bin).expect("read the binary");
    let meta = Meta {
        format: fd_project::FORMAT,
        binary: "prog".into(),
        size: data.len() as u64,
        sha256: fd_project::sha256::hex(&data),
        quick_hash: fd_project::quick_hash(&data),
        cpu,
        created_by: "test".into(),
    };
    let proj = dir.join("prog.fdproj");
    Project::create(&proj, &meta).expect("create the project");
    (bin, proj)
}

fn open(bin: &Path, proj: &Path, cpu_model: CpuModel) -> Result<fd_pipeline::Session, Error> {
    fd_pipeline::open(
        bin,
        &Options { jobs: 2, cpu_model, project_dir: Some(proj.to_path_buf()), ..Options::default() },
    )
}

/// What `project init --cpu` stores for `model` on the fixture.
fn stored(model: CpuModel) -> Option<String> {
    let image = fd_pipeline::load_image(&fixture("amiga/cpumodel")).expect("load");
    fd_pipeline::project_cpu_key(&image, model)
}

#[test]
fn only_a_model_that_is_not_the_default_is_stored() {
    for model in CpuModel::ALL {
        let key = stored(model);
        assert_eq!(key.is_some(), model != CpuModel::default(), "{model}");
        if let Some(key) = key {
            assert_eq!(key.parse::<CpuModel>(), Ok(model));
        }
    }
    // An image without models stores none, whatever the flag.
    let pe = fd_pipeline::load_image(&fixture("pe-gnu.exe")).expect("load");
    for model in CpuModel::ALL {
        assert_eq!(fd_pipeline::project_cpu_key(&pe, model), None, "{model}");
    }
}

#[test]
fn the_stored_value_reads_back_and_the_default_is_what_nothing_stores() {
    for model in CpuModel::ALL {
        let (_, proj) = project_of(&format!("read-{model}"), "amiga/cpumodel", stored(model));
        assert_eq!(fd_pipeline::project_cpu_model(&proj), Ok(model), "{model}");
        let meta = fd_project::read_meta(&proj).expect("meta");
        assert_eq!(meta.cpu, stored(model));
    }
}

#[test]
fn a_stored_value_that_is_no_model_is_an_error_with_the_path() {
    let (bin, proj) = project_of("bad", "amiga/cpumodel", Some("z80".into()));
    let message = fd_pipeline::project_cpu_model(&proj).unwrap_err();
    assert!(message.contains("project.toml") && message.contains("z80"), "{message}");
    let Err(Error::Project(message)) = open(&bin, &proj, CpuModel::default()) else {
        panic!("opened a project whose model is no model")
    };
    assert!(message.contains(proj.to_str().unwrap()) && message.contains("z80"), "{message}");
    // Also for an image that has no models.
    let (bin, proj) = project_of("bad-pe", "pe-gnu.exe", Some("z80".into()));
    assert!(matches!(open(&bin, &proj, CpuModel::default()), Err(Error::Project(_))));
}

#[test]
fn a_session_reads_the_image_with_the_model_of_its_project_or_refuses_it() {
    for stored_model in CpuModel::ALL {
        let (bin, proj) = project_of(&format!("open-{stored_model}"), "amiga/cpumodel", stored(stored_model));
        for model in CpuModel::ALL {
            match open(&bin, &proj, model) {
                Ok(session) => {
                    assert_eq!(model, stored_model, "a project of {stored_model} opened as {model}");
                    assert_eq!(session.cpu_model(), model);
                    assert!(session.project().is_some());
                }
                Err(Error::Project(message)) => {
                    assert_ne!(model, stored_model);
                    assert!(
                        message.contains(&model.to_string()) && message.contains(&stored_model.to_string()),
                        "{message}"
                    );
                    assert!(message.contains(proj.to_str().unwrap()), "{message}");
                }
                Err(other) => panic!("{other}"),
            }
        }
    }
}

#[test]
fn a_loaded_project_is_checked_as_a_project_of_a_directory_is() {
    let model =
        CpuModel::ALL.into_iter().find(|m| *m != CpuModel::default()).expect("a model besides the default");
    let (bin, proj) = project_of("loaded", "amiga/cpumodel", stored(model));
    let abi = fd_pipeline::abi_of(&fd_pipeline::load_image(&bin).expect("load"));
    let project = std::sync::Arc::new(Project::load(&proj, abi).expect("load the project"));
    let options = Options { jobs: 2, project: Some(project), ..Options::default() };
    let Err(Error::Project(message)) = fd_pipeline::open(&bin, &options) else {
        panic!("a project of {model} opened as the default model")
    };
    assert!(message.contains(&model.to_string()), "{message}");
    assert!(fd_pipeline::open(&bin, &Options { cpu_model: model, ..options }).is_ok());
}

#[test]
fn read_project_refuses_a_project_of_another_model_than_the_session_reads_with() {
    for stored_model in CpuModel::ALL {
        let (bin, proj) =
            project_of(&format!("reread-{stored_model}"), "amiga/cpumodel", stored(stored_model));
        for model in CpuModel::ALL {
            let session =
                fd_pipeline::open(&bin, &Options { jobs: 2, cpu_model: model, ..Options::default() })
                    .expect("open");
            let read = fd_pipeline::read_project(&session, &proj, false);
            if model == stored_model {
                assert!(read.is_ok(), "{model}");
            } else {
                let message = read.err().expect("a project of another model");
                assert!(
                    message.contains(&model.to_string()) && message.contains(&stored_model.to_string()),
                    "{message}"
                );
            }
        }
    }
}

#[test]
fn an_image_that_has_no_model_ignores_the_session_model() {
    let (bin, proj) = project_of("pe", "pe-gnu.exe", None);
    for model in CpuModel::ALL {
        let session = open(&bin, &proj, model).expect("a project of an image without models opens");
        assert!(session.project().is_some());
        assert!(fd_pipeline::read_project(&session, &proj, false).is_ok(), "{model}");
    }
}
