/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.crypto.password;

import infra.security.crypto.codec.Hex;
import infra.security.crypto.keygen.BytesKeyGenerator;
import infra.security.crypto.keygen.KeyGenerators;
import infra.security.crypto.util.EncodingUtils;

import java.security.MessageDigest;

/**
 * Abstract base class for password encoders
 *
 * @author Rob Worsnop
 */
public abstract class AbstractPasswordEncoder extends AbstractValidatingPasswordEncoder {

  private final BytesKeyGenerator saltGenerator;

  protected AbstractPasswordEncoder() {
    this.saltGenerator = KeyGenerators.secureRandom();
  }

  @Override
  protected String encodeNonNullPassword(String rawPassword) {
    byte[] salt = this.saltGenerator.generateKey();
    byte[] encoded = encodeAndConcatenate(rawPassword, salt);
    return String.valueOf(Hex.encode(encoded));
  }

  @Override
  protected boolean matchesNonNull(String rawPassword, String encodedPassword) {
    byte[] digested = Hex.decode(encodedPassword);
    byte[] salt = EncodingUtils.subArray(digested, 0, this.saltGenerator.getKeyLength());
    return matchesNonNull(digested, encodeAndConcatenate(rawPassword, salt));
  }

  protected abstract byte[] encodedNonNullPassword(CharSequence rawPassword, byte[] salt);

  protected byte[] encodeAndConcatenate(CharSequence rawPassword, byte[] salt) {
    return EncodingUtils.concatenate(salt, encodedNonNullPassword(rawPassword, salt));
  }

  /**
   * Constant time comparison to prevent against timing attacks.
   */
  protected static boolean matchesNonNull(byte[] expected, byte[] actual) {
    return MessageDigest.isEqual(expected, actual);
  }

}
