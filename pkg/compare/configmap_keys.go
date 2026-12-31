package compare

// compareContents sets the status, drift and coverage of a pair.
func (row *ConfigMap) compareContents(ref, tgt *reducedConfigMap) {
	row.Status = ConfigMapIncomplete
	if ref.unread || tgt.unread {
		return
	}
	row.Drift = &ConfigMapKeyDrift{}
	match(ref.keys, tgt.keys, func(k *reducedKey) string { return k.name }, func(name string, r, t []*reducedKey) {
		row.Coverage.Keys++
		switch {
		case len(t) == 0:
			row.differs(name, KeyReferenceOnly, r[0], nil)
		case len(r) == 0:
			row.differs(name, KeyTargetOnly, nil, t[0])
		case r[0].ambiguous || t[0].ambiguous:
			row.Coverage.Unavailable++
			row.Gaps = append(row.Gaps, ConfigMapGap{Key: name, Reason: ReasonKeyInDataAndBinaryData})
			return
		default:
			if change := r[0].change(t[0]); change != "" {
				row.differs(name, change, r[0], t[0])
			}
		}
		row.Coverage.Compared++
	})
	if ref.immutable != tgt.immutable {
		row.Immutable = &ConfigMapImmutable{Reference: ref.immutable, Target: tgt.immutable}
	}
	row.Coverage.Complete = row.Coverage.Unavailable == 0
	switch {
	case len(row.Keys) > 0 || row.Immutable != nil:
		row.Status = ConfigMapChanged
	case row.Coverage.Complete:
		row.Status = ConfigMapUnchanged
	}
}

// differs lists a key that differs. A nil side does not have it.
func (row *ConfigMap) differs(name string, change ConfigMapKeyChange, ref, tgt *reducedKey) {
	key := ConfigMapKey{Name: name, Change: change, Reference: ref.side(), Target: tgt.side()}
	switch change {
	case KeyReferenceOnly:
		row.Drift.ReferenceOnly++
	case KeyTargetOnly:
		row.Drift.TargetOnly++
	default:
		row.Drift.Changed++
	}
	if change == KeyValueChanged {
		key.Formatting = ref.formatting(tgt)
	}
	row.Keys = append(row.Keys, key)
}

// change returns how two values differ, or "".
func (k *reducedKey) change(other *reducedKey) ConfigMapKeyChange {
	moved, changed := k.storage != other.storage, k.exact != other.exact
	switch {
	case moved && changed:
		return KeyMovedAndChanged
	case moved:
		return KeyMoved
	case changed:
		return KeyValueChanged
	}
	return ""
}

// formatting names what two different texts differ in, if that is all.
func (k *reducedKey) formatting(other *reducedKey) ConfigMapFormatting {
	if k.storage != StorageData || other.storage != StorageData {
		return ""
	}
	for i, f := range formattings {
		if k.loose[i] == other.loose[i] {
			return f.formatting
		}
	}
	return ""
}

func (k *reducedKey) side() ConfigMapKeySide {
	switch {
	case k == nil:
		return ConfigMapKeySide{State: KeyAbsent}
	case k.ambiguous:
		// Present, but neither field is the key's place.
		return ConfigMapKeySide{State: KeyAmbiguous}
	case k.empty:
		return ConfigMapKeySide{State: KeyEmpty, Storage: k.storage}
	}
	return ConfigMapKeySide{State: KeyNonEmpty, Storage: k.storage}
}
