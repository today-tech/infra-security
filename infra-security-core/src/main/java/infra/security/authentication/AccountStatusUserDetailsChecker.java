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

package infra.security.authentication;

import infra.logging.Logger;
import infra.logging.LoggerFactory;

import infra.context.MessageSource;
import infra.context.MessageSourceAware;
import infra.context.support.MessageSourceAccessor;
import infra.util.Assert;

import infra.security.core.InfraSecurityMessageSource;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsChecker;

/**
 * @author Luke Taylor
 */
public class AccountStatusUserDetailsChecker implements UserDetailsChecker, MessageSourceAware {

  private final Logger logger = LoggerFactory.getLogger(getClass());

  protected MessageSourceAccessor messages = InfraSecurityMessageSource.getAccessor();

  @Override
  public void check(UserDetails user) {
    if (!user.isAccountNonLocked()) {
      this.logger.debug("Failed to authenticate since user account is locked");
      throw new LockedException(
              this.messages.getMessage("AccountStatusUserDetailsChecker.locked", "User account is locked"));
    }
    if (!user.isEnabled()) {
      this.logger.debug("Failed to authenticate since user account is disabled");
      throw new DisabledException(
              this.messages.getMessage("AccountStatusUserDetailsChecker.disabled", "User is disabled"));
    }
    if (!user.isAccountNonExpired()) {
      this.logger.debug("Failed to authenticate since user account is expired");
      throw new AccountExpiredException(
              this.messages.getMessage("AccountStatusUserDetailsChecker.expired", "User account has expired"));
    }
    if (!user.isCredentialsNonExpired()) {
      this.logger.debug("Failed to authenticate since user account credentials have expired");
      throw new CredentialsExpiredException(this.messages
              .getMessage("AccountStatusUserDetailsChecker.credentialsExpired", "User credentials have expired"));
    }
  }

  @Override
  public void setMessageSource(MessageSource messageSource) {
    Assert.notNull(messageSource, "messageSource is required");
    this.messages = new MessageSourceAccessor(messageSource);
  }

}
