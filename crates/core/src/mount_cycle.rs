use crate::model::UnholdError;

/// 修复结束后恢复挂载。只有弹出操作完整成功时才保留卸载状态。
#[derive(Clone, Copy)]
pub(crate) enum MountPolicy {
    Restore,
    KeepUnmounted,
}

/// 只恢复本次成功卸载的分区。一个挂载失败不能妨碍其他分区恢复。
pub(crate) fn with_unmounted<T>(
    paths: &[String],
    policy: MountPolicy,
    mut unmount: impl FnMut(&str) -> Result<(), UnholdError>,
    mut mount: impl FnMut(&str) -> Result<(), UnholdError>,
    operation: impl FnOnce() -> Result<T, UnholdError>,
) -> Result<T, UnholdError> {
    let mut released = Vec::new();
    let result = (|| {
        for path in paths {
            unmount(path)?;
            released.push(path.as_str());
        }
        operation()
    })();
    if result.is_ok() && matches!(policy, MountPolicy::KeepUnmounted) {
        return result;
    }
    let mut errors = Vec::new();
    for path in released.into_iter().rev() {
        if let Err(e) = mount(path) {
            errors.push(format!("{path} 重新挂载失败，{e}"));
        }
    }
    if errors.is_empty() {
        return result;
    }
    if let Err(e) = result {
        errors.insert(0, e.to_string());
    }
    Err(UnholdError::System(errors.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_unmount_is_restored() {
        let mut restored = Vec::new();
        let result: Result<(), _> = with_unmounted(
            &["A".into(), "B".into()],
            MountPolicy::KeepUnmounted,
            |p| {
                if p == "B" {
                    Err(UnholdError::System("busy".into()))
                } else {
                    Ok(())
                }
            },
            |p| {
                restored.push(p.to_owned());
                Ok(())
            },
            || panic!("不应开始修复"),
        );
        assert!(result.is_err());
        assert_eq!(restored, ["A"]);
    }

    #[test]
    fn restores_partitions_after_repair_or_failed_eject() {
        for policy in [MountPolicy::Restore, MountPolicy::KeepUnmounted] {
            let mut restored = Vec::new();
            let result = with_unmounted(
                &["A".into(), "B".into()],
                policy,
                |_| Ok(()),
                |p| {
                    restored.push(p.to_owned());
                    Ok(())
                },
                || match policy {
                    MountPolicy::Restore => Ok(()),
                    MountPolicy::KeepUnmounted => Err(UnholdError::System("断电失败".into())),
                },
            );
            assert_eq!(result.is_ok(), matches!(policy, MountPolicy::Restore));
            assert_eq!(restored, ["B", "A"]);
        }
    }

    #[test]
    fn reports_all_remount_errors() {
        let error = with_unmounted(
            &["A".into(), "B".into()],
            MountPolicy::Restore,
            |_| Ok(()),
            |p| Err(UnholdError::System(p.to_owned())),
            || Ok(()),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains('A') && error.contains('B'));
    }

    #[test]
    fn successful_eject_keeps_partitions_unmounted() {
        with_unmounted(
            &["A".into()],
            MountPolicy::KeepUnmounted,
            |_| Ok(()),
            |_| panic!("不应重新挂载"),
            || Ok(()),
        )
        .unwrap();
    }
}
