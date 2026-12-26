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

package infra.security.core;

import org.junit.jupiter.api.Test;

import java.util.Locale;

import infra.context.support.MessageSourceAccessor;
import infra.core.i18n.LocaleContextHolder;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests {@link InfraSecurityMessageSource}.
 */
public class SecurityMessageSourceTests {

  @Test
  public void testOperation() {
    InfraSecurityMessageSource msgs = new InfraSecurityMessageSource();
    assertThat("\u4E0D\u5141\u8BB8\u8BBF\u95EE")
            .isEqualTo(msgs.getMessage("AbstractAccessDecisionManager.accessDenied", null, Locale.SIMPLIFIED_CHINESE));
  }

  @Test
  public void testReplacableLookup() {
    // Change Locale to English
    Locale before = LocaleContextHolder.getLocale();
    LocaleContextHolder.setLocale(Locale.FRENCH);
    // Cause a message to be generated
    MessageSourceAccessor messages = InfraSecurityMessageSource.getAccessor();
    assertThat("Le jeton nonce est compromis FOOBAR").isEqualTo(messages.getMessage(
            "DigestAuthenticationFilter.nonceCompromised", new Object[] { "FOOBAR" }, "ERROR - FAILED TO LOOKUP"));
    // Revert to original Locale
    LocaleContextHolder.setLocale(before);
  }

  // SEC-3013
  @Test
  public void germanSystemLocaleWithEnglishLocaleContextHolder() {
    Locale beforeSystem = Locale.getDefault();
    Locale.setDefault(Locale.GERMAN);
    Locale beforeHolder = LocaleContextHolder.getLocale();
    LocaleContextHolder.setLocale(Locale.US);
    MessageSourceAccessor msgs = InfraSecurityMessageSource.getAccessor();
    assertThat("Access is denied")
            .isEqualTo(msgs.getMessage("AbstractAccessDecisionManager.accessDenied", "Ooops"));
    // Revert to original Locale
    Locale.setDefault(beforeSystem);
    LocaleContextHolder.setLocale(beforeHolder);
  }

}
