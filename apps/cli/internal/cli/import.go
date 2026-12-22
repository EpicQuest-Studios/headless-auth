package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/EpicQuest-Studios/headless-auth/apps/cli/internal/client"
)

const (
	userCreateUsage = "users create [--username <username>] [--email <email> --email-verified] [--password <password>]"

	// The API accepts 500 rows and 1 MiB per request; stay below the latter to
	// leave room for the JSON around the rows.
	importBatchRows  = 500
	importBatchBytes = 960 << 10
)

// readImportRows reads one JSON object per line. Errors name the line, never its
// content, because rows hold password hashes.
func readImportRows(path string) ([]json.RawMessage, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var rows []json.RawMessage
	reader := bufio.NewReader(file)
	for line := 1; ; line++ {
		data, readErr := reader.ReadBytes('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, readErr
		}
		if data = bytes.TrimSpace(data); len(data) > 0 {
			var row map[string]json.RawMessage
			if json.Unmarshal(data, &row) != nil || row == nil {
				return nil, fmt.Errorf("%s: line %d is not a JSON object", path, line)
			}
			if len(data) > importBatchBytes {
				return nil, fmt.Errorf("%s: line %d is too long", path, line)
			}
			rows = append(rows, data)
		}
		if readErr != nil {
			break
		}
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("%s: no users to import", path)
	}
	return rows, nil
}

// nextImportBatch returns how many of rows fit into one request.
func nextImportBatch(rows []json.RawMessage) int {
	size := 0
	for i, row := range rows {
		size += len(row) + 1
		if i == importBatchRows || size > importBatchBytes {
			return i
		}
	}
	return len(rows)
}

func importUsers(ctx context.Context, api client.OperatorAPI, path string) (commandResult, error) {
	rows, err := readImportRows(path)
	if err != nil {
		return commandResult{}, err
	}

	var total client.UserImportReport
	var failure string
	for done := 0; done < len(rows); {
		size := nextImportBatch(rows[done:])
		report, err := api.ImportUsers(ctx, rows[done:done+size])
		if err != nil {
			// Users created so far exist: keep their subs in the output.
			failure = fmt.Sprintf("import stopped before row %d: %v; run it again to continue, existing users are skipped", done+1, err)
			break
		}
		total.Created += report.Created
		total.Conflicts += report.Conflicts
		total.Invalid += report.Invalid
		for _, result := range report.Results {
			result.Index += done
			total.Results = append(total.Results, result)
		}
		done += size
	}
	if failure == "" && total.Invalid > 0 {
		failure = fmt.Sprintf("%d rows were not imported", total.Invalid)
	}
	return commandResult{payload: total, human: importHuman(total), failure: failure}, nil
}

func importHuman(report client.UserImportReport) string {
	lines := []string{
		fmt.Sprintf("created: %d", report.Created),
		fmt.Sprintf("conflicts: %d", report.Conflicts),
		fmt.Sprintf("invalid: %d", report.Invalid),
	}
	for _, result := range report.Results {
		ref := result.Ref
		if ref == "" {
			ref = fmt.Sprintf("row %d", result.Index+1)
		}
		detail := result.Sub
		if result.Status == "conflict" {
			detail = result.Code
		} else if result.Status != "created" {
			detail = result.Message
		}
		lines = append(lines, strings.Join([]string{result.Status, ref, detail}, "\t"))
	}
	return strings.Join(lines, "\n")
}
