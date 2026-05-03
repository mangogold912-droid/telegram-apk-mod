import os

smali_path = os.path.join(os.getcwd(), 'telegram_decoded', 'smali_classes4', 'org', 'telegram', 'ui', 'LaunchActivity.smali')

with open(smali_path, 'r') as f:
    lines = f.readlines()

# Find onCreate start
start_idx = None
for i, line in enumerate(lines):
    if '.method protected onCreate(Landroid/os/Bundle;)V' in line:
        start_idx = i
        break

# Find corresponding .end method
end_idx = None
for i in range(start_idx, len(lines)):
    if lines[i].strip() == '.end method':
        end_idx = i
        break

insert_code = [
    '    # Floating Button Overlay - 별 10조개',
    '    const-string v0, "window"',
    '    invoke-virtual {p0, v0}, Landroid/app/Activity;->getSystemService(Ljava/lang/String;)Ljava/lang/Object;',
    '    move-result-object v0',
    '    check-cast v0, Landroid/view/WindowManager;',
    '',
    '    new-instance v1, Landroid/view/WindowManager$LayoutParams;',
    '    invoke-direct {v1}, Landroid/view/WindowManager$LayoutParams;-><init>()V',
    '',
    '    const/4 v2, -0x2',
    '    iput v2, v1, Landroid/view/WindowManager$LayoutParams;->width:I',
    '    iput v2, v1, Landroid/view/WindowManager$LayoutParams;->height:I',
    '',
    '    const/16 v2, 0x7f6',
    '    iput v2, v1, Landroid/view/WindowManager$LayoutParams;->type:I',
    '',
    '    const/16 v2, 0x8',
    '    iput v2, v1, Landroid/view/WindowManager$LayoutParams;->flags:I',
    '',
    '    const v2, 0x800035',
    '    iput v2, v1, Landroid/view/WindowManager$LayoutParams;->gravity:I',
    '',
    '    new-instance v2, Landroid/widget/Button;',
    '    invoke-direct {v2, p0}, Landroid/widget/Button;-><init>(Landroid/content/Context;)V',
    '',
    '    const-string v3, "별 10조개"',
    '    invoke-virtual {v2, v3}, Landroid/widget/Button;->setText(Ljava/lang/CharSequence;)V',
    '',
    '    const/high16 v3, -0x1000000',
    '    invoke-virtual {v2, v3}, Landroid/widget/Button;->setBackgroundColor(I)V',
    '',
    '    const/4 v3, -0x1',
    '    invoke-virtual {v2, v3}, Landroid/widget/Button;->setTextColor(I)V',
    '',
    '    invoke-interface {v0, v2, v1}, Landroid/view/WindowManager;->addView(Landroid/view/View;Landroid/view/ViewGroup$LayoutParams;)V',
    ''
]

# Insert before .end method
for j, code in enumerate(reversed(insert_code)):
    lines.insert(end_idx, code + '\n')

with open(smali_path, 'w') as f:
    f.writelines(lines)

print(f'Modified {smali_path}, inserted {len(insert_code)} lines before .end method at line {end_idx}')
