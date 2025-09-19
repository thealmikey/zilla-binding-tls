// TODO: license
package io.aklivity.zilla.runtime.binding.tls.internal.types.codec;

import io.aklivity.zilla.runtime.binding.tls.internal.types.ArrayFW;
import io.aklivity.zilla.runtime.binding.tls.internal.types.Flyweight;
import io.aklivity.zilla.runtime.binding.tls.internal.types.OctetsFW;
import java.util.function.Consumer;
import org.agrona.DirectBuffer;
import org.agrona.MutableDirectBuffer;

public final class TlsCompressionMethodsFW extends Flyweight {
  public static final int FIELD_OFFSET_LENGTH = 0;

  private static final int FIELD_SIZE_LENGTH = 1;

  public static final int FIELD_OFFSET_VALUE = FIELD_OFFSET_LENGTH + FIELD_SIZE_LENGTH;

  private final OctetsFW valueRO = new OctetsFW();

  public int length() {
    return (int)(buffer().getByte(offset() + FIELD_OFFSET_LENGTH) & 0xFF);
  }

  public OctetsFW value() {
    return valueRO;
  }

  @Override
  public TlsCompressionMethodsFW wrap(DirectBuffer buffer, int offset, int maxLimit) {
    super.wrap(buffer, offset, maxLimit);
    valueRO.wrap(buffer, offset + FIELD_OFFSET_VALUE, offset + FIELD_OFFSET_VALUE + (int) length());
    checkLimit(limit(), maxLimit);
    return this;
  }

  @Override
  public TlsCompressionMethodsFW tryWrap(DirectBuffer buffer, int offset, int maxLimit) {
    if (null == super.tryWrap(buffer, offset, maxLimit)) {
      return null;
    }
    int limit;
    limit = offset + FIELD_OFFSET_VALUE + (int) length();
    if (limit > maxLimit || null == valueRO.tryWrap(buffer, offset + FIELD_OFFSET_VALUE, limit)) {
      return null;
    }
    if (limit() > maxLimit) {
      return null;
    }
    return this;
  }

  @Override
  public int limit() {
    return valueRO.limit();
  }

  @Override
  public String toString() {
    return String.format("TLS_COMPRESSION_METHODS [length=%d, value=%s]", length(), value());
  }

  public static final class Builder extends Flyweight.Builder<TlsCompressionMethodsFW> {
    public static final int DEFAULT_LENGTH = 0;

    private static final int INDEX_VALUE = 0;

    private static final int FIELD_COUNT = 1;

    private int dynamicOffsetLength;

    private final OctetsFW.Builder valueRW = new OctetsFW.Builder();

    private int lastFieldSet = -1;

    public Builder() {
      super(new TlsCompressionMethodsFW());
    }

    private Builder length(int value) {
      if (value < 0) {
        throw new IllegalArgumentException(String.format("Value %d too low for field \"length\"", value));
      }
      if (value > 0XFF) {
        throw new IllegalArgumentException(String.format("Value %d too high for field \"length\"", value));
      }
      int newLimit = limit() + FIELD_SIZE_LENGTH;
      checkLimit(newLimit, maxLimit());
      buffer().putByte(limit(), (byte)(value & 0xFF));
      dynamicOffsetLength = limit();
      limit(newLimit);
      return this;
    }

    private OctetsFW.Builder value() {
      length(DEFAULT_LENGTH);
      assert lastFieldSet == INDEX_VALUE - 1;
      return valueRW.wrap(buffer(), limit(), maxLimit());
    }

    public Builder value(OctetsFW value) {
      int size$;
      int newLimit;
      OctetsFW.Builder valueRW = value();
      if (value == null) {
        throw new IllegalArgumentException("value cannot be null for field \"value\" that does not default to null");
      }
      valueRW.set(value);
      newLimit = valueRW.build().limit();
      size$ = newLimit - limit();
      limit(dynamicOffsetLength);
      length(size$);
      limit(newLimit);
      lastFieldSet = INDEX_VALUE;
      return this;
    }

    public Builder value(Consumer<OctetsFW.Builder> mutator) {
      OctetsFW.Builder valueRW = value();
      mutator.accept(valueRW);
      int newLimit = valueRW.build().limit();
      int size$ = newLimit - limit();
      limit(dynamicOffsetLength);
      length(size$);
      limit(newLimit);
      lastFieldSet = INDEX_VALUE;
      return this;
    }

    public Builder value(DirectBuffer buffer, int offset, int length) {
      OctetsFW.Builder valueRW = value();
      valueRW.set(buffer, offset, length);
      int newLimit = valueRW.build().limit();
      int size$ = newLimit - limit();
      limit(dynamicOffsetLength);
      length(size$);
      limit(newLimit);
      lastFieldSet = INDEX_VALUE;
      return this;
    }

    @Override
    public Builder wrap(MutableDirectBuffer buffer, int offset, int maxLimit) {
      super.wrap(buffer, offset, maxLimit);
      dynamicOffsetLength = -1;
      lastFieldSet = -1;
      limit(offset);
      return this;
    }

    @Override
    public Builder wrap(ArrayFW.Builder<?, ?, ?> array) {
      super.wrap(array);
      dynamicOffsetLength = -1;
      lastFieldSet = -1;
      return this;
    }

    @Override
    public Builder rewrap() {
      super.rewrap();
      return this;
    }

    @Override
    public Builder set(TlsCompressionMethodsFW value) {
      super.set(value);
      lastFieldSet = FIELD_COUNT - 1;
      return this;
    }

    @Override
    public TlsCompressionMethodsFW build() {
      assert lastFieldSet == FIELD_COUNT - 1;
      lastFieldSet = -1;
      return super.build();
    }
  }
}
