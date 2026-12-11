# dmgbuild settings for the AgentDoor disk image. scripts/make-dmg.sh passes the paths as defines:
#   -D app=<AgentDoor.app> -D background=<this folder>/background.png -D icon=<volume icon .icns>
# The window is fixed: 640x440 points, the app on the left, an Applications link on the right,
# and background.png (+ background@2x.png for Retina) with an arrow and the hint in Japanese and English.
import os.path

app = defines["app"]  # noqa: F821 (dmgbuild provides `defines`)
app_name = os.path.basename(app)

format = "UDZO"
filesystem = "HFS+"
files = [app]
symlinks = {"Applications": "/Applications"}
hide_extensions = [app_name]
icon = defines["icon"]  # noqa: F821
background = defines["background"]  # noqa: F821 (dmgbuild also picks up background@2x.png)

# Same size as background.png. The size is the whole window frame, title bar included.
window_rect = ((200, 120), (640, 440))
default_view = "icon-view"
show_status_bar = False
show_tab_view = False
show_toolbar = False
show_pathbar = False
show_sidebar = False
show_icon_preview = False
arrange_by = None
icon_size = 128
text_size = 13
icon_locations = {
    app_name: (160, 175),
    "Applications": (480, 175),
}
