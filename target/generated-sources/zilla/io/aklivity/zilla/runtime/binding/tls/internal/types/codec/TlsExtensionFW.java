// TODO: license
package io.aklivity.zilla.runtime.binding.tls.internal.types.codec;

import io.aklivity.zilla.runtime.binding.tls.internal.types.ArrayFW;
import io.aklivity.zilla.runtime.binding.tls.internal.types.Flyweight;
import io.aklivity.zilla.runtime.binding.tls.internal.types.OctetsFW;
import java.nio.ByteOrder;
import java.util.function.Consumer;
import org.agrona.DirectBuffer;
import org.agrona.MutableDirectBuffer;

public final class TlsExtensionFW extends Flyweight {
  public static final int FIELD_OFFSET_TYPE = 0;

  private static final int FIELD_SIZE_TYPE = 2;

  public static final int FIELD_OFFSET_LENGTH = FIELD_OFFSET_TYPE + FIELD_SIZE_TYPE;

  private static final int FIELD_SIZE_LENGTH = 2;

  public static final int FIELD_OFFSET_DATA = FIELD_OFFSET_LENGTH + FIELD_SIZE_LENGTH;

  private final OctetsFW dataRO = new OctetsFW();

  public int type() {
    return (int)(buffer().getShort(offset() + FIELD_OFFSET_TYPE, ByteOrder.BIG_ENDIAN) & 0xFFFF);
  }

  public int length() {
    return (int)(buffer().getShort(offset() + FIELD_OFFSET_LENGTH, ByteOrder.BIG_ENDIAN) & 0xFFFF);
  }

  public OctetsFW data() {
    return dataRO;
  }

  @Override
  public TlsExtensionFW wrap(DirectBuffer buffer, int offset, int maxLimit) {
    super.wrap(buffer, offset, maxLimit);
    dataRO.wrap(buffer, offset + FIELD_OFFSET_DATA, offset + FIELD_OFFSET_DATA + (int) length());
    checkLimit(limit(), maxLimit);
    return this;
  }

  @Override
  public TlsExtensionFW tryWrap(DirectBuffer buffer, int offset, int maxLimit) {
    if (null == super.tryWrap(buffer, offset, maxLimit)) {
      return null;
    }
    int limit;
    limit = offset + FIELD_OFFSET_DATA + (int) length();
    if (limit > maxLimit || null == dataRO.tryWrap(buffer, offset + FIELD_OFFSET_DATA, limit)) {
      return null;
    }
    if (limit() > maxLimit) {
      return null;
    }
    return this;
  }

  @Override
  public int limit() {
    return dataRO.limit();
  }

  @Override
  public String toString() {
    return String.format("TLS_EXTENSION [type=%d, length=%d, data=%s]", type(), length(), data());
  }

  public static final class Builder extends Flyweight.Builder<TlsExtensionFW> {
    private static final int INDEX_TYPE = 0;

    public static final int DEFAULT_LENGTH = 0;

    private static final int INDEX_DATA = 1;

    private static final int FIELD_COUNT = 2;

    private int dynamicOffsetLength;

    private final OctetsFW.Builder dataRW = new OctetsFW.Builder();

    private int lastFieldSet = -1;

    public Builder() {
      super(new TlsExtensionFW());
    }

    public Builder type(int value) {
      if (value < 0) {
        throw new IllegalArgumentException(String.format("Value %d too low for field \"type\"", value));
      }
      if (value > 0xFFFF) {
        throw new IllegalArgumentException(String.format("Value %d too high for field \"type\"", value));
      }
      assert lastFieldSet == INDEX_TYPE - 1;
      int newLimit = limit() + FIELD_SIZE_TYPE;
      checkLimit(newLimit, maxLimit());
      buffer().putShort(limit(), (short)(value & 0xFFFF), ByteOrder.BIG_ENDIAN);
      lastFieldSet = INDEX_TYPE;
      limit(newLimit);
      return this;
    }

    private Builder length(int value) {
      if (value < 0) {
        throw new IllegalArgumentException(String.format("Value %d too low for field \"length\"", value));
      }
      if (value > 0xFFFF) {
        throw new IllegalArgumentException(String.format("Value %d too high for field \"length\"", value));
      }
      int newLimit = limit() + FIELD_SIZE_LENGTH;
      checkLimit(newLimit, maxLimit());
      buffer().putShort(limit(), (short)(value & 0xFFFF), ByteOrder.BIG_ENDIAN);
      dynamicOffsetLength = limit();
      limit(newLimit);
      return this;
    }

    private OctetsFW.Builder data() {
      length(DEFAULT_LENGTH);
      assert lastFieldSet == INDEX_DATA - 1;
      return dataRW.wrap(buffer(), limit(), maxLimit());
    }

    public Builder data(OctetsFW value) {
      int size$;
      int newLimit;
      OctetsFW.Builder dataRW = data();
      if (value == null) {
        throw new IllegalArgumentException("value cannot be null for field \"data\" that does not default to null");
      }
      dataRW.set(value);
      newLimit = dataRW.build().limit();
      size$ = newLimit - limit();
      limit(dynamicOffsetLength);
      length(size$);
      limit(newLimit);
      lastFieldSet = INDEX_DATA;
      return this;
    }

    public Builder data(Consumer<OctetsFW.Builder> mutator) {
      OctetsFW.Builder dataRW = data();
      mutator.accept(dataRW);
      int newLimit = dataRW.build().limit();
      int size$ = newLimit - limit();
      limit(dynamicOffsetLength);
      length(size$);
      limit(newLimit);
      lastFieldSet = INDEX_DATA;
      return this;
    }

    public Builder data(DirectBuffer buffer, int offset, int length) {
      OctetsFW.Builder dataRW = data();
      dataRW.set(buffer, offset, length);
      int newLimit = dataRW.build().limit();
      int size$ = newLimit - limit();
      limit(dynamicOffsetLength);
      length(size$);
      limit(newLimit);
      lastFieldSet = INDEX_DATA;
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
    public Builder set(TlsExtensionFW value) {
      super.set(value);
      lastFieldSet = FIELD_COUNT - 1;
      return this;
    }

    @Override
    public TlsExtensionFW build() {
      assert lastFieldSet == FIELD_COUNT - 1;
      lastFieldSet = -1;
      return super.build();
    }
  }
}
