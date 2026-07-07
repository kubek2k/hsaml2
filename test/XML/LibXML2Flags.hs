module XML.LibXML2Flags (tests) where

import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BSC
import System.IO (hClose, hPutStr, openTempFile)
import System.Directory (removeFile, getTemporaryDirectory)
import Control.Exception (bracket)
import qualified Test.HUnit as U

import SAML2.XML.LibXML2

tests :: U.Test
tests = U.test
  [ U.TestLabel "libxml2 parser must not resolve external file:// entities (XXE)"
    $ U.TestCase $ do
      tmpDir <- getTemporaryDirectory
      bracket
        (do
          (path, h) <- openTempFile tmpDir "hsaml2-xxe-marker.txt"
          hPutStr h marker
          hClose h
          return path)
        removeFile
        $ \path -> do
          let payload = BSC.pack $
                "<?xml version=\"1.0\"?>\n" ++
                "<!DOCTYPE r [<!ENTITY xxe SYSTEM \"file://" ++ path ++ "\">]>\n" ++
                "<r>&xxe;</r>\n"
          doc <- fromBytes_UnsafeForTesting payload
          out <- c14n C14N_1_0 Nothing False Nothing doc
          U.assertBool
            ("libxml2 resolved external entity; marker leaked into c14n output: " ++ show out)
            (not (BSC.pack marker `BS.isInfixOf` out))
  ]
  where
    marker = "HSAML2_XXE_LEAK_MARKER_7f3a9c1b"
