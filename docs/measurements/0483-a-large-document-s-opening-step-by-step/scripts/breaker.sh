#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The fix round's two new tests against the product code before the round
# (the round's change to document/mod.rs and imp.rs reversed): each must fail.
set -u
block=$PWD; tree=$block/target/m0483-breaker-tree; rm -rf "$tree"; mkdir -p "$tree"
tar --exclude=./target --exclude='./target-*' --exclude=./.git --exclude=./fuzz -cf - . | tar -x -C "$tree"
cp -a fuzz "$tree/fuzz" 2>/dev/null; rm -rf "$tree/fuzz/target"
(cd "$tree" && patch -R -p1 --no-backup-if-mismatch) <<'ROUNDPATCH' || { echo "the round's patch did not reverse"; exit 1; }
diff --git a/crates/atomos-text-editor/src/document/imp.rs b/crates/atomos-text-editor/src/document/imp.rs
index c5446904357..1786fc1e8b7 100644
--- a/crates/atomos-text-editor/src/document/imp.rs
+++ b/crates/atomos-text-editor/src/document/imp.rs
@@ -86,9 +86,6 @@ pub struct Document {
     pub(super) large_file_mode: Cell<Option<super::LargeFileMode>>,
     /// The language the large-file mode set aside, set again as it is left.
     pub(super) withheld_language: RefCell<Option<sourceview5::Language>>,
-    /// The weight of the text the last move put into the document, counted
-    /// as it was moved, until the read that moved it weighs it.
-    pub(super) moved: Cell<Option<atomos_text_editor_model::weight::Weight>>,
     /// The watch on the file, while the document has a native one.
     pub(super) monitor: RefCell<Option<gio::FileMonitor>>,
     /// The file's entity tag when it was last read or written.
@@ -150,7 +147,6 @@ impl Default for Document {
             language_chosen: Cell::new(false),
             large_file_mode: Cell::new(None),
             withheld_language: RefCell::new(None),
-            moved: Cell::new(None),
             monitor: RefCell::new(None),
             etag: RefCell::new(None),
             etag_queries: Cell::new(0),
diff --git a/crates/atomos-text-editor/src/document/mod.rs b/crates/atomos-text-editor/src/document/mod.rs
index 8087a53a3ff..4995614754e 100644
--- a/crates/atomos-text-editor/src/document/mod.rs
+++ b/crates/atomos-text-editor/src/document/mod.rs
@@ -183,6 +183,34 @@ pub struct Loaded {
     pub content_type: Option<String>,
 }
 
+/// What a read moved into the document, replacing its text: the weight of
+/// the text, counted as it was moved ([`Document::moved_in`]), and where
+/// some of it was read as escapes -- bytes of no encoding, or U+0000, which
+/// GTK's buffer cannot hold -- the conversion fallback's error, which the
+/// read returns once its text is in place: every character is read, and
+/// the person told.
+struct Moved {
+    /// The text's weight.
+    weight: Weight,
+    /// GtkSourceView's `CONVERSION_FALLBACK`, where escapes were read.
+    fallback: Option<glib::Error>,
+}
+
+impl Moved {
+    /// The read's result as its caller returns it: `value`, or the
+    /// conversion fallback's error.
+    fn said<T>(self, value: T) -> Result<T, glib::Error> {
+        self.fallback.map_or(Ok(value), Err)
+    }
+}
+
+/// The escape GtkSourceView's loader writes for a byte of no encoding, and
+/// a read in an encoding a person chose ([`Document::read_converted`]) for
+/// U+0000, which GTK's buffer refuses (`gtk_text_buffer_insert` takes valid
+/// UTF-8 alone, which `g_utf8_validate` ends at U+0000): `\00`, as the
+/// loader writes the byte 0.
+const NUL_ESCAPE: &str = "\\00";
+
 impl Document {
     /// A new, empty document without a file, whose draft is written into
     /// `drafts`.
@@ -479,20 +507,17 @@ impl Document {
             .property("location", gio::File::for_path(STANDARD_INPUT))
             .build();
         let result = self.loaded_by(&loader, &scratch).await;
-        if result.is_ok() {
+        if let Ok(moved) = &result {
             self.set_newline_type(loader.newline_type());
             self.set_charset(loader.encoding().charset().to_string());
-            self.weigh(self.guessed_language(None));
-        }
-        let replaced = replaced(&result);
-        if replaced {
+            self.weigh(moved.weight, self.guessed_language(None));
             self.set_modified(self.char_count() > 0);
         }
         // The text read is held nowhere else: it is due its draft.
-        self.read_ended(replaced.then(|| self.char_count() > 0));
+        self.read_ended(result.is_ok().then(|| self.char_count() > 0));
         self.unmark_busy();
         self.emit_by_name::<()>("title-changed", &[]);
-        result
+        result.and_then(|moved| moved.said(()))
     }
 
     /// Sets the document's language as a person chose it: `None` is plain
@@ -557,11 +582,12 @@ impl Document {
         self.highlight_as_due();
     }
 
-    /// Weighs the text just read (measurement 0202) and gives it `language`:
-    /// in the large-file mode where it has [`LARGE`] characters or more, or
-    /// a line of more than [`LONG_LINE`], counted as the read moved it in
-    /// ([`Self::moved_in`]), or else, where the read moved nothing, over
-    /// the text as it stands, a slice at a time. In the mode `language` is
+    /// Weighs the text just read (measurement 0202) by its `weight` -- that
+    /// of the text the read moved in, counted as it was moved
+    /// ([`Self::moved_in`]), or where it moved nothing, the text's as it
+    /// stands ([`Self::weight`]) -- and gives it `language`: in the
+    /// large-file mode where it has [`LARGE`] characters or more, or a line
+    /// of more than [`LONG_LINE`]. In the mode `language` is
     /// set aside rather than given -- a document without a language before
     /// the read is never given one, so that no context engine is made for
     /// its text --, for GtkSourceView's context engine analyses the text of
@@ -569,9 +595,8 @@ impl Document {
     /// the 0202's long lines cost as much with the highlighting off --, and
     /// its matching brackets are not highlighted; out of it, the language
     /// is given.
-    fn weigh(&self, language: Option<sourceview5::Language>) {
+    fn weigh(&self, weight: Weight, language: Option<sourceview5::Language>) {
         let imp = self.imp();
-        let weight = imp.moved.take().unwrap_or_else(|| self.weight());
         let mode = mode_of(weight);
         if mode.is_some() {
             imp.withheld_language.replace(language);
@@ -734,28 +759,33 @@ impl Document {
         self.set_loading(true);
         self.clear_failure();
         self.set_suggest_admin(false);
-        let result = self.read(syntax, charset).await;
-        if let Err(error) = &result {
-            self.track(error);
-        }
+        let read = self.read(syntax, charset).await;
         // Text a read of nothing leaves, held nowhere else, is due its
         // draft, as standard input's is.
-        let unwritten = result
+        let unwritten = read
             .as_ref()
-            .is_ok_and(|(_, origin)| self.held_nowhere_else(*origin));
-        let remnant = match &result {
+            .is_ok_and(|(_, origin, _)| self.held_nowhere_else(*origin));
+        let remnant = match &read {
             // The draft holds what it was written from: a remnant's draft
             // is read back as one; a read that failed changed nothing.
-            Ok((_, Origin::Draft)) | Err(_) => self.remnant(),
-            Ok((_, Origin::Nowhere)) => (part || self.remnant()) && unwritten,
-            Ok((_, Origin::File)) => false,
+            Ok((_, Origin::Draft, _)) | Err(_) => self.remnant(),
+            Ok((_, Origin::Nowhere, _)) => (part || self.remnant()) && unwritten,
+            Ok((_, Origin::File, _)) => false,
         };
+        let replaced = read.is_ok();
+        let result = read.and_then(|(loaded, _, moved)| match moved {
+            Some(moved) => moved.said(loaded),
+            None => Ok(loaded),
+        });
+        if let Err(error) = &result {
+            self.track(error);
+        }
         self.set_remnant(remnant);
         // A read that failed leaves whether the text is due its draft as
         // it was.
-        self.read_ended(replaced(&result).then_some(unwritten));
+        self.read_ended(replaced.then_some(unwritten));
         self.unmark_busy();
-        result.map(|(loaded, _)| loaded)
+        result
     }
 
     /// Reads the document again from its file, in `charset` where given,
@@ -774,36 +804,39 @@ impl Document {
         self.clear_failure();
         let cursor = self.iter_at_mark(&self.get_insert());
         let (line, offset) = (cursor.line(), cursor.line_offset());
-        let result = self.read_file(&file, charset).await;
-        match &result {
-            Ok(_) => {
-                self.set_modified(false);
-                self.set_was_restored(false);
-                self.set_remnant(false);
-                self.restore_cursor(line, offset);
-                self.discard_draft();
-                let language = self
-                    .imp()
-                    .withheld_language
-                    .take()
-                    .or_else(|| self.language());
-                self.weigh(language);
-            }
-            Err(error) => self.track(error),
+        let read = self.read_file(&file, charset).await;
+        if let Ok((_, moved)) = &read {
+            self.set_modified(false);
+            self.set_was_restored(false);
+            self.set_remnant(false);
+            self.restore_cursor(line, offset);
+            self.discard_draft();
+            let language = self
+                .imp()
+                .withheld_language
+                .take()
+                .or_else(|| self.language());
+            self.weigh(moved.weight, language);
+        }
+        let replaced = read.is_ok();
+        let result = read.and_then(|(loaded, moved)| moved.said(loaded));
+        if let Err(error) = &result {
+            self.track(error);
         }
-        self.read_ended(replaced(&result).then_some(false));
+        self.read_ended(replaced.then_some(false));
         self.unmark_busy();
         result
     }
 
-    /// The reading of [`Self::load`], and where its text came from. A text
-    /// held nowhere else ([`Self::held_nowhere_else`]) is modified; one of
-    /// a file is not, and a draft's is.
+    /// The reading of [`Self::load`], where its text came from, and what it
+    /// moved in, where it moved any. A text held nowhere else
+    /// ([`Self::held_nowhere_else`]) is modified; one of a file is not, and
+    /// a draft's is. An error is a read that left the text as it was.
     async fn read(
         &self,
         syntax: Option<&SessionLanguage>,
         charset: Option<&str>,
-    ) -> Result<(Loaded, Origin), glib::Error> {
+    ) -> Result<(Loaded, Origin, Option<Moved>), glib::Error> {
         let draft = self.draft_file();
         let draft_exists = draft
             .query_info_future(
@@ -813,24 +846,24 @@ impl Document {
             )
             .await
             .is_ok();
-        let (loaded, origin) = if draft_exists {
-            let loaded = self.read_draft(&draft).await?;
+        let (loaded, origin, moved) = if draft_exists {
+            let moved = self.read_draft(&draft).await?;
             self.set_was_restored(true);
             self.set_modified(true);
-            (loaded, Origin::Draft)
+            (Loaded::default(), Origin::Draft, Some(moved))
         } else if let Some(file) = self.file() {
             match self.read_file(&file, charset).await {
-                Ok(loaded) => (loaded, Origin::File),
+                Ok((loaded, moved)) => (loaded, Origin::File, Some(moved)),
                 Err(error) if error.matches(gio::IOErrorEnum::NotFound) => {
                     // A file named on the command line that is not there
                     // yet: the document is its first text (upstream).
                     self.set_read_only(false);
-                    (Loaded::default(), Origin::Nowhere)
+                    (Loaded::default(), Origin::Nowhere, None)
                 }
                 Err(error) => return Err(error),
             }
         } else {
-            (Loaded::default(), Origin::Nowhere)
+            (Loaded::default(), Origin::Nowhere, None)
         };
         let start = self.start_iter();
         self.imp().quiet.set(true);
@@ -853,8 +886,13 @@ impl Document {
             }
             _ => self.guessed_language(loaded.content_type.as_deref()),
         };
-        self.weigh(language);
-        Ok((loaded, origin))
+        // A read that moved nothing left the text it found -- what a person
+        // typed meanwhile, say --, weighed as it stands.
+        let weight = moved
+            .as_ref()
+            .map_or_else(|| self.weight(), |moved| moved.weight);
+        self.weigh(weight, language);
+        Ok((loaded, origin, moved))
     }
 
     /// Whether the text a read of `origin` left is held nowhere else: it
@@ -866,11 +904,12 @@ impl Document {
     /// Reads the document's file -- in `charset` where given, else through
     /// its own `GtkSourceFile` -- and keeps what the file said of itself:
     /// the one way a file is read, whichever way its encoding is known.
+    /// What the file said, and what the read moved in.
     async fn read_file(
         &self,
         file: &gio::File,
         charset: Option<&str>,
-    ) -> Result<Loaded, glib::Error> {
+    ) -> Result<(Loaded, Moved), glib::Error> {
         // A file on a volume not mounted is asked again once its volume is
         // mounted; what that second asking does not tell is not known.
         let mut mounted = false;
@@ -906,15 +945,16 @@ impl Document {
         if let Some(error) = refusal(size) {
             return Err(error);
         }
-        if let Some(charset) = charset {
-            self.read_converted(file, charset).await?;
+        let moved = if let Some(charset) = charset {
+            self.read_converted(file, charset).await?
         } else {
             let scratch = self.scratch();
             let loader = sourceview5::FileLoader::new(&scratch, &self.imp().source);
-            self.loaded_by(&loader, &scratch).await?;
+            let moved = self.loaded_by(&loader, &scratch).await?;
             self.set_newline_type(loader.newline_type());
             self.set_charset(loader.encoding().charset().to_string());
-        }
+            moved
+        };
         self.set_externally_modified(false);
         let found = info.as_ref().map_or_else(Loaded::default, |info| Loaded {
             size: u64::try_from(info.size()).unwrap_or(0),
@@ -925,7 +965,7 @@ impl Document {
             .is_some_and(|info| info.boolean("filesystem::readonly"));
         self.set_read_only(read_only);
         self.watch(info.as_ref().and_then(etag_of));
-        Ok(found)
+        Ok((found, moved))
     }
 
     /// Reads `file`'s bytes and converts them from `charset`: the text of
@@ -933,8 +973,11 @@ impl Document {
     /// GtkSourceView's loader cannot be told in its Rust binding. The bytes
     /// are read and converted on GIO's threads, their steps dispatched at
     /// [`READ_PRIORITY`], and the text moved into the document as a
-    /// loader's is ([`Self::moved_in`]).
-    async fn read_converted(&self, file: &gio::File, charset: &str) -> Result<(), glib::Error> {
+    /// loader's is ([`Self::moved_in`]). U+0000, which GTK's buffer refuses,
+    /// is read as the loader reads the byte 0, an escape ([`NUL_ESCAPE`]),
+    /// and the read says so as the loader does, by the conversion
+    /// fallback's error: no character is lost without a word.
+    async fn read_converted(&self, file: &gio::File, charset: &str) -> Result<Moved, glib::Error> {
         let priority = glib::Priority::from(READ_PRIORITY);
         let converter = gio::CharsetConverter::new("UTF-8", charset)?;
         let read = file.read_future(priority).await?;
@@ -950,32 +993,40 @@ impl Document {
         // GLib's conversion into UTF-8 writes UTF-8 alone: read without a
         // second check, which could not fail.
         let text = String::from_utf8_lossy(&text);
-        let text = text.as_ref();
+        let escaped = text.contains('\0').then(|| text.replace('\0', NUL_ESCAPE));
+        let fallback = escaped.is_some().then(|| {
+            glib::Error::new(
+                sourceview5::FileLoaderError::ConversionFallback,
+                "the text holds the character U+0000, read as an escape",
+            )
+        });
+        let text = escaped.as_deref().unwrap_or(text.as_ref());
         let newline = newline_of(text);
         let mut rest = if self.enables_implicit_trailing_newline() {
             text.strip_suffix(newline.text()).unwrap_or(text)
         } else {
             text
         };
-        self.moved_in(|| {
-            let (slice, after) = rest.split_at(slice_end(rest));
-            rest = after;
-            (!slice.is_empty()).then(|| slice.to_owned())
-        })
-        .await;
+        let weight = self
+            .moved_in(|| {
+                let (slice, after) = rest.split_at(slice_end(rest));
+                rest = after;
+                (!slice.is_empty()).then(|| slice.to_owned())
+            })
+            .await;
         self.set_newline_type(newline);
         self.set_charset(charset.to_owned());
-        Ok(())
+        Ok(Moved { weight, fallback })
     }
 
     /// Reads the document's draft through a `GtkSourceFile` of its own, which
-    /// leaves the document's file as it is.
-    async fn read_draft(&self, draft: &gio::File) -> Result<Loaded, glib::Error> {
+    /// leaves the document's file as it is, and what it moved in.
+    async fn read_draft(&self, draft: &gio::File) -> Result<Moved, glib::Error> {
         let source = sourceview5::File::new();
         source.set_location(Some(draft));
         let scratch = self.scratch();
         let loader = sourceview5::FileLoader::new(&scratch, &source);
-        self.loaded_by(&loader, &scratch).await?;
+        let moved = self.loaded_by(&loader, &scratch).await?;
         self.set_newline_type(loader.newline_type());
         if let Some(file) = self.file() {
             // The file's own state, for the read-only mark and the watch.
@@ -991,7 +1042,7 @@ impl Document {
                 self.watch(etag_of(&info));
             }
         }
-        Ok(Loaded::default())
+        Ok(moved)
     }
 
     /// Runs `loader`, which writes into `scratch` ([`Self::scratch`]), its
@@ -1000,7 +1051,7 @@ impl Document {
     /// fails, or whose loader is cancelled, leaves the document's text as it
     /// was. A conversion
     /// fallback read every character, those of no encoding as escapes: its
-    /// text is moved in, and its error returned ([`replaced`]).
+    /// text is moved in, and its error kept ([`Moved`]).
     /// GtkSourceView tells the progress, and drops its callbacks, on the
     /// main thread, where the guard of the document lets it be used. The
     /// loader's steps run at [`READ_PRIORITY`].
@@ -1008,7 +1059,7 @@ impl Document {
         &self,
         loader: &sourceview5::FileLoader,
         scratch: &sourceview5::Buffer,
-    ) -> Result<(), glib::Error> {
+    ) -> Result<Moved, glib::Error> {
         let document = glib::thread_guard::ThreadGuard::new(self.clone());
         let read = gio::GioFuture::new(loader, move |loader, cancellable, send| {
             loader.load_async_with_callback(
@@ -1019,31 +1070,36 @@ impl Document {
             );
         })
         .await;
-        if !replaced(&read) {
-            return read;
-        }
-        self.moved_in(|| {
-            let mut start = scratch.start_iter();
-            let mut end = scratch.iter_at_offset(i32::try_from(SLICE).unwrap_or(i32::MAX));
-            if let Some(lines) =
-                scratch.iter_at_line(i32::try_from(SLICE_LINES).unwrap_or(i32::MAX))
-                && lines < end
-            {
-                end = lines;
-            }
-            // A line end of two characters is moved whole: no step ends
-            // with half of one.
-            let mut before = end;
-            if end.char() == '\n' && before.backward_char() && before.char() == '\r' {
-                end.forward_char();
+        let fallback = match read {
+            Ok(()) => None,
+            Err(error) if error.matches(sourceview5::FileLoaderError::ConversionFallback) => {
+                Some(error)
             }
-            let slice = scratch.text(&start, &end, true);
-            // Taken out as it is moved: the text is held once, not twice.
-            scratch.delete(&mut start, &mut end);
-            (!slice.is_empty()).then(|| slice.into())
-        })
-        .await;
-        read
+            Err(error) => return Err(error),
+        };
+        let weight = self
+            .moved_in(|| {
+                let mut start = scratch.start_iter();
+                let mut end = scratch.iter_at_offset(i32::try_from(SLICE).unwrap_or(i32::MAX));
+                if let Some(lines) =
+                    scratch.iter_at_line(i32::try_from(SLICE_LINES).unwrap_or(i32::MAX))
+                    && lines < end
+                {
+                    end = lines;
+                }
+                // A line end of two characters is moved whole: no step ends
+                // with half of one.
+                let mut before = end;
+                if end.char() == '\n' && before.backward_char() && before.char() == '\r' {
+                    end.forward_char();
+                }
+                let slice = scratch.text(&start, &end, true);
+                // Taken out as it is moved: the text is held once, not twice.
+                scratch.delete(&mut start, &mut end);
+                (!slice.is_empty()).then(|| slice.into())
+            })
+            .await;
+        Ok(Moved { weight, fallback })
     }
 
     /// A buffer no view shows, which a read writes into before its text is
@@ -1064,10 +1120,11 @@ impl Document {
     /// read ([`Self::is_locked`]). As GtkSourceView's loader, the move is no
     /// step a person undoes, and leaves the text unmodified: the read's
     /// caller says whether it is. The slices are weighed as they are moved,
-    /// for the read's caller to weigh the text by ([`Self::weigh`]): no walk
-    /// over the text's lines of its own, which held the main loop once for
-    /// as long as the lines were many (measurement 0483).
-    async fn moved_in(&self, mut next: impl FnMut() -> Option<String>) {
+    /// and their weight returned for the read's caller to weigh the text by
+    /// ([`Self::weigh`]): no walk over the text's lines of its own, which
+    /// held the main loop once for as long as the lines were many
+    /// (measurement 0483).
+    async fn moved_in(&self, mut next: impl FnMut() -> Option<String>) -> Weight {
         self.begin_irreversible_action();
         let (mut start, mut end) = self.bounds();
         self.delete(&mut start, &mut end);
@@ -1086,10 +1143,10 @@ impl Document {
             }
         }
         self.end_irreversible_action();
-        self.imp().moved.set(Some(weight));
         self.set_modified(false);
         let start = self.start_iter();
         self.select_quietly(&start, &start);
+        weight
     }
 
     /// Saves the document to its file, or to `target` where given (and the
@@ -1504,9 +1561,6 @@ impl Document {
     /// read leaves. A person's edit during the read was stopped
     /// ([`Self::is_locked`]): the text is the read's alone.
     fn read_ended(&self, unwritten: Option<bool>) {
-        // A move a read made and did not weigh -- its conversion fell back
-        // on escapes -- is no weight of a later read's.
-        self.imp().moved.set(None);
         if let Some(unwritten) = unwritten {
             self.imp().needs_draft.set(unwritten);
         }
@@ -1737,16 +1791,6 @@ fn mode_of(weight: Weight) -> Option<LargeFileMode> {
     }
 }
 
-/// Whether a read that ended with `result` replaced the document's text:
-/// it succeeded, or fell back on escapes for the bytes of no encoding,
-/// having read every character (GtkSourceView's `CONVERSION_FALLBACK`).
-fn replaced<T>(result: &Result<T, glib::Error>) -> bool {
-    result
-        .as_ref()
-        .err()
-        .is_none_or(|error| error.matches(sourceview5::FileLoaderError::ConversionFallback))
-}
-
 /// Where the first slice of `text` a read moves into the document ends, in
 /// bytes ([`Document::moved_in`]): after [`SLICE`] characters or
 /// [`SLICE_LINES`] lines, whichever comes first, or all of `text`, and
ROUNDPATCH
grep -c "struct Moved" "$tree/crates/atomos-text-editor/src/document/mod.rs"
log=$(cd "$tree" && CARGO_TARGET_DIR=$tree/target-dev nice -n 19 cargo test --locked -p atomos-text-editor --test window --no-run 2>&1); rc=$?
bin=$(echo "$log" | grep -o 'Executable tests/window.rs ([^)]*)' | sed 's/.*(//; s/)//')
[ -n "$bin" ] || { echo "$log" | grep -E "^error|-->" | head -20; echo "build exit=$rc"; exit 1; }
case "$bin" in /*) ;; *) bin=$tree/$bin ;; esac
for t in a_file_read_in_an_encoding_named_reads_u_0000_as_the_loader_s_escape_and_says_so a_text_read_with_escapes_is_weighed_as_any_text_read; do
  (cd "$tree" && nice -n 19 timeout 900 "$bin" --exact "$t" 2>&1) | grep -E "^test |panicked|left:|right:|CRITICAL|assertion" | head -8; echo "breaker $t exit=${PIPESTATUS[0]}"
done
rm -rf "$tree"
