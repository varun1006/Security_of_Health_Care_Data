const moongose = require('mongoose');

const uploadFileSchema = new moongose.Schema({
    fileName: { type: String, required: true },
    fileOriginalName: { type: String, required: true },
    userId: { type: moongose.Schema.Types.ObjectId },
    // SHA-256 of the stored file, set at upload time. Not required: files uploaded before this existed have none.
    fileHash: { type: String },
}, { timestamps: true });

const uploadFile = moongose.model('uploadFile', uploadFileSchema);
module.exports = uploadFile;