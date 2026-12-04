// Keep the command name; preflight shares the runtime validator.
import('./preflight.mjs').then(({ inspectConfig, describeUpload }) => {
  const { upload } = inspectConfig(process.argv.slice(2))
  if (upload) console.log(describeUpload(upload))
  console.log('Approov configuration is valid')
}).catch(err => {
  console.error(err.message)
  process.exitCode = 1
})
