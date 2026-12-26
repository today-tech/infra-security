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

package infra.security.config.ldap;

import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.beans.factory.config.BeanDefinition;
import infra.beans.factory.config.RuntimeBeanReference;
import infra.beans.factory.support.BeanDefinitionBuilder;
import infra.beans.factory.xml.BeanDefinitionParser;
import infra.beans.factory.xml.ParserContext;
import infra.util.StringUtils;
import infra.util.xml.DomUtils;
import org.w3c.dom.Element;

import infra.security.config.Elements;
import infra.security.config.authentication.PasswordEncoderParser;

/**
 * Ldap authentication provider namespace configuration.
 *
 * @author Luke Taylor
 */
public class LdapProviderBeanDefinitionParser implements BeanDefinitionParser {

  private final Logger logger = LoggerFactory.getLogger(getClass());

  private static final String ATT_USER_DN_PATTERN = "user-dn-pattern";

  private static final String ATT_USER_PASSWORD = "password-attribute";

  private static final String ATT_HASH = PasswordEncoderParser.ATT_HASH;

  private static final String DEF_USER_SEARCH_FILTER = "uid={0}";

  static final String PROVIDER_CLASS = "infra.security.ldap.authentication.LdapAuthenticationProvider";

  static final String BIND_AUTH_CLASS = "infra.security.ldap.authentication.BindAuthenticator";

  static final String PASSWD_AUTH_CLASS = "infra.security.ldap.authentication.PasswordComparisonAuthenticator";

  @Override
  public BeanDefinition parse(Element elt, ParserContext parserContext) {
    RuntimeBeanReference contextSource = LdapUserServiceBeanDefinitionParser.parseServerReference(elt,
            parserContext);
    BeanDefinition searchBean = LdapUserServiceBeanDefinitionParser.parseSearchBean(elt, parserContext);
    String userDnPattern = elt.getAttribute(ATT_USER_DN_PATTERN);
    String[] userDnPatternArray = new String[0];
    if (StringUtils.hasText(userDnPattern)) {
      userDnPatternArray = new String[] { userDnPattern };
      // TODO: Validate the pattern and make sure it is a valid DN.
    }
    else if (searchBean == null) {
      this.logger.info("No search information or DN pattern specified. Using default search filter '"
              + DEF_USER_SEARCH_FILTER + "'");
      BeanDefinitionBuilder searchBeanBuilder = BeanDefinitionBuilder
              .rootBeanDefinition(LdapUserServiceBeanDefinitionParser.LDAP_SEARCH_CLASS);
      searchBeanBuilder.getRawBeanDefinition().setSource(elt);
      searchBeanBuilder.addConstructorArgValue("");
      searchBeanBuilder.addConstructorArgValue(DEF_USER_SEARCH_FILTER);
      searchBeanBuilder.addConstructorArgValue(contextSource);
      searchBean = searchBeanBuilder.getBeanDefinition();
    }
    BeanDefinitionBuilder authenticatorBuilder = BeanDefinitionBuilder.rootBeanDefinition(BIND_AUTH_CLASS);
    Element passwordCompareElt = DomUtils.getChildElementByTagName(elt, Elements.LDAP_PASSWORD_COMPARE);
    if (passwordCompareElt != null) {
      authenticatorBuilder = BeanDefinitionBuilder.rootBeanDefinition(PASSWD_AUTH_CLASS);
      String passwordAttribute = passwordCompareElt.getAttribute(ATT_USER_PASSWORD);
      if (StringUtils.hasText(passwordAttribute)) {
        authenticatorBuilder.addPropertyValue("passwordAttributeName", passwordAttribute);
      }
      Element passwordEncoderElement = DomUtils.getChildElementByTagName(passwordCompareElt,
              Elements.PASSWORD_ENCODER);
      String hash = passwordCompareElt.getAttribute(ATT_HASH);
      if (passwordEncoderElement != null) {
        if (StringUtils.hasText(hash)) {
          parserContext.getReaderContext()
                  .warning("Attribute 'hash' cannot be used with 'password-encoder' and " + "will be ignored.",
                          parserContext.extractSource(elt));
        }
        PasswordEncoderParser pep = new PasswordEncoderParser(passwordEncoderElement, parserContext);
        authenticatorBuilder.addPropertyValue("passwordEncoder", pep.getPasswordEncoder());
      }
      else if (StringUtils.hasText(hash)) {
        authenticatorBuilder.addPropertyValue("passwordEncoder",
                PasswordEncoderParser.createPasswordEncoderBeanDefinition(hash));
      }
    }
    authenticatorBuilder.addConstructorArgValue(contextSource);
    authenticatorBuilder.addPropertyValue("userDnPatterns", userDnPatternArray);
    if (searchBean != null) {
      authenticatorBuilder.addPropertyValue("userSearch", searchBean);
    }
    BeanDefinitionBuilder ldapProvider = BeanDefinitionBuilder.rootBeanDefinition(PROVIDER_CLASS);
    ldapProvider.addConstructorArgValue(authenticatorBuilder.getBeanDefinition());
    ldapProvider
            .addConstructorArgValue(LdapUserServiceBeanDefinitionParser.parseAuthoritiesPopulator(elt, parserContext));
    ldapProvider.addPropertyValue("userDetailsContextMapper",
            LdapUserServiceBeanDefinitionParser.parseUserDetailsClassOrUserMapperRef(elt, parserContext));
    return ldapProvider.getBeanDefinition();
  }

}
