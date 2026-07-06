{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
module Bindings.HTTPRedirect (tests) where

import qualified Codec.Compression.Zlib.Raw as DEFLATE
import Control.Exception (SomeException, evaluate, try)
import qualified Data.ByteString.Base64.Lazy as Base64L
import qualified Data.ByteString.Char8 as BSC
import qualified Data.ByteString.Lazy as BSL
import Data.Time (UTCTime(..), fromGregorian)
import qualified Test.HUnit as U
import Data.ByteString.Char8 (unpack)
import GHC.Stats (getRTSStats, getRTSStatsEnabled, allocated_bytes)
import Network.HTTP.Types.URI (renderQuery, urlEncode)
import System.Mem (performGC)

import SAML2.XML
import SAML2.Core.Versioning
import SAML2.Core.Identifiers
import SAML2.Core.Assertions
import SAML2.Core.Protocols
import SAML2.Bindings.HTTPRedirect

import XML
import XML.Keys

tests :: U.Test
tests = U.test
  [ U.TestCase $ do 
      let baseURI = "https://ServiceProvider.com/SAML/SLO/Browser"
          request = 
            (RequestLogoutRequest $ LogoutRequest
              (RequestAbstractType $ ProtocolType
                "d2b7c388cec36fa7c39c28fd298644a8"
                SAML20
                (UTCTime (fromGregorian 2004 1 21) (19*60*60+49))
                (Just $ uri baseURI)
                (Identified ConsentUnspecified)
                (Just $ Issuer $ simpleNameID NameIDFormatEntity "https://IdentityProvider.com/SAML")
                Nothing
                []
                (Just $ BSC.pack "0043bfc1bc45110dae17004005b13a2b"))
              Nothing
              Nothing
              (NotEncrypted $ IdentifierName $ simpleNameID NameIDFormatPersistent "005a06e0-ad82-110d-a556-004005b13a2b")
              ["1"])
      query <- unpack . renderQuery True <$> encodeQuery (Just privkey1) request
      decodedRequest <- decodeURI pubkey1 (uri $ baseURI ++ query)
      U.assertEqual "request" request decodedRequest
  , U.TestCase $ do
      let baseURI = "https://IdentityProvider.com/SAML" 
          resp = (LogoutResponse $ StatusResponseType
                          (ProtocolType
                            "b0730d21b628110d8b7e004005b13a2b"
                            SAML20
                            (UTCTime (fromGregorian 2004 1 21) (19*60*60+49))
                            (Just $ uri baseURI)
                            (Identified ConsentUnspecified)
                            (Just $ Issuer $ simpleNameID NameIDFormatEntity "https://ServiceProvider.com/SAML")
                            Nothing
                            []
                            (Just $ BSC.pack "0043bfc1bc45110dae17004005b13a2b"))
                          (Just "d2b7c388cec36fa7c39c28fd298644a8")
                          successStatus)
      query <- unpack . renderQuery True <$> encodeQuery (Just privkey1) resp
      decodedResponse <- decodeURI pubkey1 (uri $ baseURI ++ query)
      U.assertEqual "response" resp decodedResponse
  , U.TestLabel "DEFLATE decompression bomb rejected"
    $ U.TestCase $ do
      -- Bug: decodeURI runs DEFLATE.decompress unbounded, BEFORE any signature
      -- check. A few kilobytes of attacker input can inflate to many megabytes
      -- (or gigabytes) -> unauthenticated memory exhaustion.
      --
      -- The payload is a well-formed XML document <foo x="AAA..." /> whose
      -- attribute value is 20 MB of 'A's. It compresses to a handful of KB
      -- with DEFLATE (single long back-reference). HXT parses attribute values
      -- eagerly into an XmlTree, so on the vulnerable path decodeURI allocates
      -- ~20+ MB while processing the payload before unpickling fails. A safe
      -- implementation caps DEFLATE output at a sensible size (say ~1 MB) and
      -- rejects the payload after allocating only a few MB.
      --
      -- We use GHC RTS allocation counters as the discriminator. It is a
      -- deterministic measure of work done (unaffected by CPU speed), and it
      -- is essentially free at test-time.
      enabled <- getRTSStatsEnabled
      if not enabled
        then U.assertFailure
          "GHC RTS stats disabled; the test suite must be built with \
          \-with-rtsopts=-T to measure allocation of decodeURI."
        else do
          let baseURI = "https://ServiceProvider.com/SAML/SLO/Browser"
              -- 20 MB of 'A' compresses to << 100 KB of DEFLATE output.
              payloadBytes = 20 * 1024 * 1024
              padding = BSL.replicate payloadBytes 0x41 -- 'A'
              xmlBytes = BSL.fromStrict "<foo x=\""
                <> padding
                <> BSL.fromStrict "\"/>"
              compressed = DEFLATE.compressWith
                DEFLATE.defaultCompressParams
                  { DEFLATE.compressLevel = DEFLATE.bestCompression }
                xmlBytes
              samlEncoded = BSL.toStrict $ Base64L.encode compressed
              query = "?SAMLRequest="
                <> BSC.unpack (urlEncode True samlEncoded)
          -- Force construction of the URL so its cost isn't counted against
          -- decodeURI.
          _ <- evaluate (length query)
          performGC
          before <- getRTSStats
          _ <- try (decodeURI pubkey1 (uri (baseURI <> query)))
            :: IO (Either SomeException AnyRequest)
          after <- getRTSStats
          let delta = allocated_bytes after - allocated_bytes before
              cap = 5 * 1024 * 1024 -- 5 MB
          U.assertBool
            ("decodeURI allocated " ++ show delta
              ++ " bytes while decoding a DEFLATE bomb (safe implementations "
              ++ "must cap decompression; expected < " ++ show cap ++ " bytes)")
            (fromIntegral delta < (cap :: Integer))
  ]
