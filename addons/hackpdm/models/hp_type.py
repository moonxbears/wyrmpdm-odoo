import logging
import re

from odoo import fields, models

_logger = logging.getLogger(__name__)


class hp_type(models.Model):
    _name = "hp.type"
    _description = "file type"
    _inherit = ["hp.common.model", "hp.admin.only"]

    description = fields.Char(string="description")
    file_ext = fields.Char(string="file extension")
    type_regex = fields.Char(string="regex type")
    icon = fields.Image(string="icon image", attachment=True)
    cat_id = fields.Many2one(comodel_name="hp.category", string="default category")

    def matches_filename(self, name):
        """Return True if filename matches this type's type_regex or trailing file_ext."""
        self.ensure_one()
        if not isinstance(name, str) or not name:
            return False
        if self.type_regex:
            try:
                if re.search(self.type_regex, name, re.IGNORECASE):
                    return True
            except re.error as exc:
                _logger.warning("Invalid type_regex on hp.type %s (%s): %s", self.id, self.type_regex, exc)
        if self.file_ext:
            ext = name.rsplit(".", 1)[1].lstrip(".").lower() if "." in name else ""
            return bool(ext) and ext == self.file_ext.strip().lstrip(".").lower()
        return False
