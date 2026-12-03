package db

// 漏洞复现步骤证据截图（finding_images）：上传/粘贴落盘 + 元数据表。
// 文件本体存 dataDir/finding-images/<finding_id>/<random>.<ext>，删除 finding 时
// ON DELETE CASCADE 清元数据（文件目录由 server 侧一并清理）。

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type FindingImage struct {
	ID        int64  `json:"id,string"`
	FindingID int64  `json:"finding_id,string"`
	Step      int    `json:"step"`
	Position  int    `json:"position"`
	File      string `json:"file"`
	Mime      string `json:"mime"`
	Size      int64  `json:"size"`
	Caption   string `json:"caption"`
	CreatedAt string `json:"created_at"`
	URL       string `json:"url,omitempty"` // server 层组装的访问地址
}

func scanFindingImage(scan func(dest ...any) error) (*FindingImage, error) {
	img := &FindingImage{}
	var createdAt time.Time
	err := scan(&img.ID, &img.FindingID, &img.Step, &img.Position,
		&img.File, &img.Mime, &img.Size, &img.Caption, &createdAt)
	if err != nil {
		return nil, err
	}
	img.CreatedAt = createdAt.Format("2006-01-02 15:04:05")
	return img, nil
}

const findingImageCols = `id, finding_id, step, position, file, mime, size, COALESCE(caption,''), created_at`

// AddFindingImage 插入一条截图元数据（position 由调用方给定，仅影响排序）。
func (d *DB) AddFindingImage(ctx context.Context, img *FindingImage) (*FindingImage, error) {
	out, err := scanFindingImage(
		d.QueryRowContext(ctx, `
INSERT INTO finding_images (finding_id, step, position, file, mime, size, caption)
VALUES ($1,$2,$3,$4,$5,$6,$7)
RETURNING `+findingImageCols,
			img.FindingID, img.Step, img.Position, img.File, img.Mime, img.Size, img.Caption).Scan)
	if err != nil {
		return nil, err
	}
	out.URL = img.URL
	return out, nil
}

// ListFindingImages 按 step+position 排序返回某漏洞的全部截图。
func (d *DB) ListFindingImages(ctx context.Context, findingID int64) ([]*FindingImage, error) {
	rows, err := d.QueryContext(ctx, `
SELECT `+findingImageCols+` FROM finding_images WHERE finding_id=$1 ORDER BY step, position, id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*FindingImage
	for rows.Next() {
		img, err := scanFindingImage(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, img)
	}
	return out, rows.Err()
}

// GetFindingImage 取单张截图元数据；不存在返回 (nil, nil)。
func (d *DB) GetFindingImage(ctx context.Context, findingID, id int64) (*FindingImage, error) {
	img, err := scanFindingImage(
		d.QueryRowContext(ctx,
			`SELECT `+findingImageCols+` FROM finding_images WHERE finding_id=$1 AND id=$2`,
			findingID, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return img, err
}

// DeleteFindingImage 删除截图元数据，返回文件名供 server 清理文件本体。
func (d *DB) DeleteFindingImage(ctx context.Context, findingID, id int64) (string, error) {
	var file string
	err := d.QueryRowContext(ctx,
		`DELETE FROM finding_images WHERE finding_id=$1 AND id=$2 RETURNING file`,
		findingID, id).Scan(&file)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return file, err
}

// MoveFindingImage 调整截图排序（position 越小越靠前）。
func (d *DB) MoveFindingImage(ctx context.Context, findingID, id int64, position int) error {
	_, err := d.ExecContext(ctx,
		`UPDATE finding_images SET position=$3 WHERE finding_id=$1 AND id=$2`,
		findingID, id, position)
	return err
}
