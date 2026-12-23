// SYNTHETIC: part of the Echo Frontier demo package. Do not use.
const { fetchAvatar } = require("./lib/avatar");
const { createBackup } = require("./lib/backup");
const { restoreSession } = require("./lib/session");
const { mergeSettings } = require("./lib/settings");
const { status } = require("./lib/status");
const { readUpload } = require("./lib/uploads");
const { render } = require("./lib/template");

module.exports = {
  createBackup, fetchAvatar, mergeSettings, readUpload, render, restoreSession, status,
};
